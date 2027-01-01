//! D11: updates. Manual only: the user asks to check, then confirms the install.
//!
//! Each channel has one small manifest on GitHub Releases (`update.json`) with
//! the newest version, its installer's address, SHA-256 and signature. The
//! installer is downloaded only from this project's releases, its SHA-256 and
//! its signature (minisign, made in CI with the key in the repository secrets)
//! must both match, and only then is it started. A mismatch deletes the file.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Interrupt, SystemError, SystemErrorCode};

/// This build's version: `VETTO_VERSION` from the installer build, else the
/// crate version (development builds).
pub const VERSION: &str = match option_env!("VETTO_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Whether this is the Dev channel build (`VETTO_CHANNEL=dev`).
pub const DEV_CHANNEL: bool = match option_env!("VETTO_CHANNEL") {
    Some(c) => matches!(c.as_bytes(), b"dev"),
    None => false,
};

const REPO: &str = "https://github.com/NavesDev/vetto-scanner/releases";

/// Where each channel's manifest lives. Stable: the newest release that is not
/// a pre-release. Dev: a fixed pre-release, `dev-channel`, that CI updates.
pub fn manifest_url() -> String {
    if DEV_CHANNEL {
        format!("{REPO}/download/dev-channel/update.json")
    } else {
        format!("{REPO}/latest/download/update.json")
    }
}

/// Installers are only downloaded from here.
fn allowed_prefix() -> String {
    format!("{REPO}/download/")
}

/// The public half of the signing key (Tauri's base64 wrapping of a minisign key).
const PUBLIC_KEY: &str = include_str!("update.pub");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Update {
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// The installer's `.sig` file: base64 of a minisign signature.
    pub signature: String,
    #[serde(default)]
    pub notes: Option<String>,
}

fn fail(code: SystemErrorCode, msg: impl Into<String>) -> SystemError {
    SystemError::new(code, msg)
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(timeout)
        .user_agent(concat!("vetto/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Whether `latest` is newer than `current`. Both must be semantic versions.
pub fn is_newer(latest: &str, current: &str) -> Result<bool, SystemError> {
    let parse = |v: &str| {
        semver::Version::parse(v.trim_start_matches('v')).map_err(|e| {
            fail(
                SystemErrorCode::UpdateFailed,
                format!("not a version: {v:?} ({e})"),
            )
        })
    };
    Ok(parse(latest)? > parse(current)?)
}

/// Reads the manifest at `url`; `Some` when it names a newer version than `current`.
pub fn check(url: &str, current: &str) -> Result<Option<Update>, SystemError> {
    let resp = agent(Duration::from_secs(30)).get(url).call();
    let body = match resp {
        Ok(r) => r.into_string().map_err(|e| {
            fail(
                SystemErrorCode::UpdateFailed,
                format!("cannot read the update information: {e}"),
            )
        })?,
        Err(ureq::Error::Status(404, _)) => {
            return Err(fail(
                SystemErrorCode::UpdateFailed,
                "no update information published for this channel yet",
            ));
        }
        Err(ureq::Error::Status(s, _)) => {
            return Err(fail(
                SystemErrorCode::UpdateFailed,
                format!("GitHub answered {s}"),
            ));
        }
        Err(ureq::Error::Transport(t)) => {
            return Err(fail(
                SystemErrorCode::UpdateFailed,
                format!("no connection to GitHub: {t}"),
            ));
        }
    };
    let u: Update = serde_json::from_str(&body).map_err(|e| {
        fail(
            SystemErrorCode::UpdateFailed,
            format!("the update information does not parse: {e}"),
        )
    })?;
    Ok(is_newer(&u.version, current)?.then_some(u))
}

/// Checks `data`'s signature against `public_key` (both in Tauri's base64 form).
fn signature_ok(public_key: &str, signature: &str) -> Result<SigCheck, SystemError> {
    let reject = |m: String| fail(SystemErrorCode::UpdateRejected, m);
    let b64 = |s: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map_err(|e| reject(format!("bad base64: {e}")))
            .and_then(|b| String::from_utf8(b).map_err(|e| reject(format!("bad text: {e}"))))
    };
    let pk = minisign_verify::PublicKey::decode(&b64(public_key)?)
        .map_err(|e| reject(format!("bad public key: {e}")))?;
    let sig = minisign_verify::Signature::decode(&b64(signature)?)
        .map_err(|e| reject(format!("bad signature: {e}")))?;
    Ok(SigCheck { pk, sig })
}

struct SigCheck {
    pk: minisign_verify::PublicKey,
    sig: minisign_verify::Signature,
}

/// Downloads the installer into `dir`, checking SHA-256 and signature.
/// `progress` gets (bytes so far, total when known).
pub fn download(
    u: &Update,
    dir: &Path,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64, Option<u64>),
) -> Result<PathBuf, Interrupt> {
    download_from(u, dir, &allowed_prefix(), PUBLIC_KEY, cancel, progress)
}

fn download_from(
    u: &Update,
    dir: &Path,
    prefix: &str,
    public_key: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64, Option<u64>),
) -> Result<PathBuf, Interrupt> {
    let reject = |m: String| -> Interrupt { fail(SystemErrorCode::UpdateRejected, m).into() };
    if !u.url.starts_with(prefix) {
        return Err(reject(format!(
            "the installer is not on this project's releases: {}",
            u.url
        )));
    }
    let name = u
        .url
        .rsplit('/')
        .next()
        .filter(|n| {
            n.ends_with(".exe")
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .ok_or_else(|| reject(format!("unexpected installer name in {}", u.url)))?;
    let check = signature_ok(public_key, &u.signature).map_err(Interrupt::from)?;
    let mut verifier = check
        .pk
        .verify_stream(&check.sig)
        .map_err(|e| reject(format!("the signature is not from Vetto's key: {e}")))?;

    let io = |what: &str, e: std::io::Error| -> Interrupt {
        fail(SystemErrorCode::IoFailure, format!("{what}: {}", e.kind()))
            .with_path(dir.to_string_lossy())
            .into()
    };
    std::fs::create_dir_all(dir).map_err(|e| io("cannot create the download folder", e))?;
    let final_path = dir.join(name);
    let part = dir.join(format!("{name}.part"));

    let resp = agent(Duration::from_secs(60))
        .get(&u.url)
        .call()
        .map_err(|e| -> Interrupt {
            fail(
                SystemErrorCode::UpdateFailed,
                format!("cannot download the update: {e}"),
            )
            .into()
        })?;
    let total = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok());
    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&part).map_err(|e| io("cannot write the update", e))?;
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break Err(Interrupt::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => {
                break Err(fail(
                    SystemErrorCode::UpdateFailed,
                    format!("the download stopped: {}", e.kind()),
                )
                .into());
            }
        };
        let chunk = &buf[..n];
        sha.update(chunk);
        verifier.update(chunk);
        if let Err(e) = file.write_all(chunk) {
            break Err(io("cannot write the update", e));
        }
        done += n as u64;
        progress(done, total);
    };
    drop(file);
    let checked = result.and_then(|()| {
        let got: String = sha.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !got.eq_ignore_ascii_case(u.sha256.trim()) {
            return Err(reject(format!(
                "SHA-256 does not match: expected {}, got {got}",
                u.sha256
            )));
        }
        verifier
            .finalize()
            .map_err(|e| reject(format!("the signature does not match the file: {e}")))
    });
    if let Err(e) = checked {
        // Never leave a file that failed its checks where it could be run.
        if let Err(rm) = std::fs::remove_file(&part) {
            crate::obs::event(
                "update_cleanup_failed",
                serde_json::json!({ "path": part.to_string_lossy(), "error": rm.kind().to_string() }),
            );
        }
        return Err(e);
    }
    std::fs::rename(&part, &final_path).map_err(|e| io("cannot finish the download", e))?;
    Ok(final_path)
}

/// Starts the checked installer: `/P` passive (progress only, no questions),
/// `/UPDATE` (keeps reports and settings, see installer-hooks.nsh) and `/R`
/// (opens Vetto again when done). The caller then exits so the
/// installer can replace its files.
pub fn install(installer: &Path) -> Result<(), SystemError> {
    std::process::Command::new(installer)
        .args(["/P", "/UPDATE", "/R"])
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            fail(
                SystemErrorCode::UpdateFailed,
                format!("cannot start the installer: {e}"),
            )
            .with_path(installer.to_string_lossy())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A test-only key pair: the payload below is signed with its private half,
    // which is not kept anywhere.
    const TEST_PUB: &str = include_str!("../../../tests/fixtures/update/test.key.pub");
    const TEST_SIG: &str = include_str!("../../../tests/fixtures/update/payload.bin.sig");
    const PAYLOAD: &[u8] = include_bytes!("../../../tests/fixtures/update/payload.bin");

    fn sha(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    fn update(url: String, sha256: String) -> Update {
        Update {
            version: "9.9.9".into(),
            url,
            sha256,
            signature: TEST_SIG.into(),
            notes: None,
        }
    }

    #[test]
    fn versions_compare_as_semver() {
        assert!(is_newer("0.0.1-dev.10", "0.0.1-dev.9").unwrap());
        assert!(is_newer("v0.1.0", "0.0.1-dev.9").unwrap());
        assert!(!is_newer("0.0.1-dev.6", "0.0.1-dev.6").unwrap());
        assert!(!is_newer("0.0.1-dev.9", "0.0.1").unwrap());
        assert_eq!(
            is_newer("latest", "1.0.0").unwrap_err().code,
            SystemErrorCode::UpdateFailed
        );
    }

    #[test]
    fn the_real_public_key_parses() {
        let k = base64::engine::general_purpose::STANDARD
            .decode(PUBLIC_KEY.trim())
            .unwrap();
        minisign_verify::PublicKey::decode(&String::from_utf8(k).unwrap()).unwrap();
        assert!(manifest_url().starts_with(REPO));
    }

    #[test]
    fn check_reads_the_manifest() {
        let mut server = mockito::Server::new();
        let m = server
            .mock("GET", "/update.json")
            .with_body(
                r#"{"version":"0.0.1-dev.9","url":"u","sha256":"s","signature":"g","notes":"n"}"#,
            )
            .expect(2)
            .create();
        let url = format!("{}/update.json", server.url());
        assert_eq!(
            check(&url, "0.0.1-dev.8").unwrap().unwrap().version,
            "0.0.1-dev.9"
        );
        assert!(check(&url, "0.0.1-dev.9").unwrap().is_none());
        m.assert();
        server
            .mock("GET", "/missing.json")
            .with_status(404)
            .create();
        let e = check(&format!("{}/missing.json", server.url()), "1.0.0").unwrap_err();
        assert_eq!(e.code, SystemErrorCode::UpdateFailed);
        server.mock("GET", "/bad.json").with_body("{").create();
        let e = check(&format!("{}/bad.json", server.url()), "1.0.0").unwrap_err();
        assert!(e.message.contains("does not parse"));
    }

    #[test]
    fn download_keeps_a_file_only_when_hash_and_signature_match() {
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/r/Vetto_9.9.9_x64-setup.exe")
            .with_body(PAYLOAD)
            .create();
        let prefix = format!("{}/r/", server.url());
        let url = format!("{prefix}Vetto_9.9.9_x64-setup.exe");
        let dir = tempfile::tempdir().unwrap();
        let never = AtomicBool::new(false);

        let ok = update(url.clone(), sha(PAYLOAD));
        let p = download_from(&ok, dir.path(), &prefix, TEST_PUB, &never, &|_, _| {}).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), PAYLOAD);

        // Wrong SHA-256: rejected and no file left behind.
        let dir2 = tempfile::tempdir().unwrap();
        let bad = update(url.clone(), "00".repeat(32));
        let e = download_from(&bad, dir2.path(), &prefix, TEST_PUB, &never, &|_, _| {});
        assert!(
            matches!(e, Err(Interrupt::Failed(ref e)) if e.code == SystemErrorCode::UpdateRejected)
        );
        assert_eq!(std::fs::read_dir(dir2.path()).unwrap().count(), 0);

        // Signed by another key (the real one): rejected before downloading.
        let e = download_from(&ok, dir2.path(), &prefix, PUBLIC_KEY, &never, &|_, _| {});
        assert!(
            matches!(e, Err(Interrupt::Failed(ref e)) if e.code == SystemErrorCode::UpdateRejected)
        );

        // Anywhere but this project's releases: rejected.
        let e = download_from(
            &ok,
            dir2.path(),
            "https://github.com/x/",
            TEST_PUB,
            &never,
            &|_, _| {},
        );
        assert!(
            matches!(e, Err(Interrupt::Failed(ref e)) if e.code == SystemErrorCode::UpdateRejected)
        );
        assert_eq!(std::fs::read_dir(dir2.path()).unwrap().count(), 0);
    }

    /// `VETTO_UPDATE_SIG_TEST=<folder>` with an `update.json` and the installer it
    /// names, signed with the real key: checks that CI's signatures verify here.
    #[test]
    fn real_signature_verifies_when_asked() {
        let Some(dir) = std::env::var_os("VETTO_UPDATE_SIG_TEST") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let u: Update =
            serde_json::from_str(&std::fs::read_to_string(dir.join("update.json")).unwrap())
                .unwrap();
        let name = u.url.rsplit('/').next().unwrap();
        let data = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(sha(&data), u.sha256);
        let c = signature_ok(PUBLIC_KEY, &u.signature).unwrap();
        c.pk.verify(&data, &c.sig, false).unwrap();
        let mut bad = data.clone();
        bad[0] ^= 1;
        assert!(c.pk.verify(&bad, &c.sig, false).is_err());
    }

    #[test]
    fn a_tampered_file_fails_the_signature() {
        let mut server = mockito::Server::new();
        let mut tampered = PAYLOAD.to_vec();
        tampered[0] ^= 1;
        server
            .mock("GET", "/r/Vetto-setup.exe")
            .with_body(&tampered)
            .create();
        let prefix = format!("{}/r/", server.url());
        // The hash matches the tampered file; only the signature catches it.
        let u = update(format!("{prefix}Vetto-setup.exe"), sha(&tampered));
        let dir = tempfile::tempdir().unwrap();
        let e = download_from(
            &u,
            dir.path(),
            &prefix,
            TEST_PUB,
            &AtomicBool::new(false),
            &|_, _| {},
        );
        assert!(
            matches!(e, Err(Interrupt::Failed(ref e)) if e.code == SystemErrorCode::UpdateRejected && e.message.contains("signature"))
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
