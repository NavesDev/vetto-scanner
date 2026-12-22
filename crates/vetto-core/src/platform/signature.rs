//! Authenticode check through `Get-AuthenticodeSignature`, which also knows
//! catalog-signed Windows files. One PowerShell process per batch; paths go in
//! as JSON on stdin and results come back by index, so file names never touch a
//! command line. No `unsafe` and no WinVerifyTrust bindings (workspace lint).
//!
//! `UnknownError` (not a valid PE, a text file, …) means "cannot tell" and maps to
//! `unknown`, which never raises a verdict. Only `HashMismatch` and `NotTrusted`
//! are broken signatures.

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$paths = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$i = 0
$out = foreach ($p in @($paths)) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $n = $null
    if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject }
    [pscustomobject]@{ i = $i; s = [string]$s.Status; t = [string]$s.SignatureType; n = $n }
  } catch {
    [pscustomobject]@{ i = $i; s = 'Error'; t = ''; n = $_.Exception.GetType().Name }
  }
  $i++
}
ConvertTo-Json -InputObject @($out) -Compress
"#;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::Deserialize;

use crate::engines::process;
use crate::error::{Interrupt, SystemError, SystemErrorCode};
use crate::report::Signature;

const BATCH: usize = 500;

#[derive(Debug, Clone)]
pub struct SignatureConfig {
    pub powershell: PathBuf,
    /// Per batch.
    pub timeout: Duration,
}

impl Default for SignatureConfig {
    fn default() -> Self {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        Self {
            powershell: root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
            timeout: Duration::from_secs(5 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub status: Signature,
    /// Common name of the signer, when there is a certificate.
    pub signer: Option<String>,
}

#[derive(Deserialize)]
struct Row {
    i: usize,
    s: String,
    #[serde(default)]
    n: Option<String>,
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [
            c[0],
            c.get(1).copied().unwrap_or(0),
            c.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..4 {
            if k <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * k)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn encoded_command() -> OsString {
    let utf16: Vec<u8> = SCRIPT.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&utf16).into()
}

/// `CN=Valve Corp., O=Valve Corp., …` → `Valve Corp.`
fn common_name(subject: &str) -> Option<String> {
    subject
        .split(", ")
        .find_map(|part| part.strip_prefix("CN="))
        .map(|cn| cn.trim_matches('"').to_owned())
}

fn status(s: &str) -> Option<Signature> {
    Some(match s {
        "Valid" => Signature::Valid,
        "NotSigned" => Signature::Unsigned,
        "HashMismatch" => Signature::Altered,
        "NotTrusted" => Signature::Invalid,
        "UnknownError" | "NotSupportedFileFormat" | "Incompatible" | "Error" => Signature::Unknown,
        _ => return None,
    })
}

fn bad(msg: impl Into<String>) -> SystemError {
    SystemError::new(
        SystemErrorCode::EngineUnexpectedOutput,
        format!("signature check: {}", msg.into()),
    )
}

/// Reads one batch's answer. Every path must come back exactly once.
pub fn parse(stdout: &[u8], count: usize) -> Result<Vec<SignatureInfo>, SystemError> {
    let text = String::from_utf8_lossy(stdout);
    let rows: Vec<Row> =
        serde_json::from_str(text.trim()).map_err(|e| bad(format!("invalid JSON: {e}")))?;
    let mut out: Vec<Option<SignatureInfo>> = vec![None; count];
    for r in rows {
        let st = status(&r.s).ok_or_else(|| bad(format!("unknown status {:?}", r.s)))?;
        let signer = if st == Signature::Unknown {
            None
        } else {
            r.n.as_deref().and_then(common_name)
        };
        let slot = out
            .get_mut(r.i)
            .ok_or_else(|| bad("result for a file that was not asked"))?;
        if slot.replace(SignatureInfo { status: st, signer }).is_some() {
            return Err(bad("two results for one file"));
        }
    }
    out.into_iter()
        .map(|o| o.ok_or_else(|| bad("a file came back without a result")))
        .collect()
}

/// Checks the signature of each file (absolute paths).
pub fn check(
    cfg: &SignatureConfig,
    files: &[PathBuf],
    cancel: &AtomicBool,
) -> Result<BTreeMap<PathBuf, SignatureInfo>, Interrupt> {
    let mut out = BTreeMap::new();
    let args: Vec<OsString> = vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-EncodedCommand".into(),
        encoded_command(),
    ];
    for batch in files.chunks(BATCH) {
        let names: Vec<String> = batch
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let input = serde_json::to_vec(&names)
            .map_err(|e| SystemError::new(SystemErrorCode::Internal, e.to_string()))?;
        let run = process::run_tool(&cfg.powershell, &args, input, cfg.timeout, cancel)?;
        if run.code != Some(0) {
            return Err(bad(format!("PowerShell exit code {:?}", run.code)).into());
        }
        for (p, info) in batch.iter().zip(parse(&run.stdout, batch.len())?) {
            out.insert(p.clone(), info);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn parses_real_output() {
        // Captured on 2026-12-21: notepad copy (catalog), a fake MZ, a text file, a missing file.
        let out = br#"[{"i":0,"s":"Valid","t":"Catalog","n":"CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"},{"i":1,"s":"UnknownError","t":"None","n":null},{"i":2,"s":"NotSigned","t":"None","n":null},{"i":3,"s":"Error","t":"","n":"FileNotFoundException"}]"#;
        let r = parse(out, 4).unwrap();
        assert_eq!(
            r[0],
            SignatureInfo {
                status: Signature::Valid,
                signer: Some("Microsoft Windows".into())
            }
        );
        assert_eq!(r[1].status, Signature::Unknown);
        assert_eq!(r[2].status, Signature::Unsigned);
        assert_eq!(
            r[3],
            SignatureInfo {
                status: Signature::Unknown,
                signer: None
            }
        );
    }

    #[test]
    fn broken_signatures() {
        let r = parse(
            br#"[{"i":0,"s":"HashMismatch","n":"CN=X"},{"i":1,"s":"NotTrusted","n":"CN=Y"}]"#,
            2,
        )
        .unwrap();
        assert_eq!(r[0].status, Signature::Altered);
        assert_eq!(r[1].status, Signature::Invalid);
    }

    #[test]
    fn incomplete_or_odd_answers_stop() {
        assert!(
            parse(br#"[{"i":0,"s":"Valid","n":null}]"#, 2).is_err(),
            "missing file"
        );
        assert!(
            parse(br#"[{"i":0,"s":"Valid"},{"i":0,"s":"Valid"}]"#, 1).is_err(),
            "duplicate"
        );
        assert!(
            parse(br#"[{"i":5,"s":"Valid"}]"#, 1).is_err(),
            "out of range"
        );
        assert!(
            parse(br#"[{"i":0,"s":"SomethingNew"}]"#, 1).is_err(),
            "unknown status"
        );
        assert!(parse(b"#< CLIXML", 1).is_err(), "not JSON");
    }

    #[test]
    fn common_names() {
        assert_eq!(
            common_name("CN=Valve Corp., O=Valve Corp., C=US").as_deref(),
            Some("Valve Corp.")
        );
        assert_eq!(common_name("O=Nobody").as_deref(), None);
    }

    #[cfg(windows)]
    #[test]
    fn real_check_on_windows_files() {
        let cfg = SignatureConfig::default();
        if !cfg.powershell.is_file() {
            eprintln!("skipped: no Windows PowerShell");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("ação & x");
        std::fs::create_dir_all(&sub).unwrap();
        let notepad = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("notepad.exe");
        let copy = sub.join("nota $(y).exe");
        std::fs::copy(&notepad, &copy).unwrap();
        let unsigned = std::env::current_exe().unwrap(); // this test binary: a real, unsigned PE
        let text = dir.path().join("t.txt");
        std::fs::write(&text, b"x").unwrap();
        let r = check(
            &cfg,
            &[
                notepad.clone(),
                copy.clone(),
                unsigned.clone(),
                text.clone(),
            ],
            &AtomicBool::new(false),
        )
        .unwrap();
        // notepad.exe is catalog-signed: a desktop validates it, a CI runner
        // may not (UnknownError). The odd path must not change the answer.
        assert_eq!(r[&copy], r[&notepad]);
        assert_eq!(r[&text].status, Signature::Unknown);
        if r[&notepad].status != Signature::Valid {
            // Hosted CI runners answer UnknownError for every file.
            eprintln!("Authenticode checks unavailable here; real assertions skipped");
            return;
        }
        assert_eq!(r[&copy].signer.as_deref(), Some("Microsoft Windows"));
        assert_eq!(r[&unsigned].status, Signature::Unsigned);
        assert_eq!(r[&text].status, Signature::Unknown);
    }
}
