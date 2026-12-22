//! Real VirusTotal API, hash lookups only (D6). Opt-in: needs `VETTO_VT_TEST=1`
//! and a key (`VT_API_KEY` or the one stored with `vetto config set-key`).
//! Uses 3 requests of the free quota. Never prints the key.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use vetto_core::engines::virustotal::client::{Answer, VtApi};
use vetto_core::setup;

/// SHA-256 of the 68-byte EICAR test string. Only the hash is sent; no file
/// is created, so nothing reaches Defender.
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// A hash nobody has uploaded.
const NEVER_SEEN: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn client() -> Option<impl VtApi> {
    if std::env::var("VETTO_VT_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set VETTO_VT_TEST=1 to call the real API");
        return None;
    }
    let (key, _) = setup::vt_key()
        .unwrap()
        .expect("no VirusTotal key configured");
    Some(setup::vt_client(key))
}

#[test]
fn real_api_answers_as_the_adapter_expects() {
    let Some(vt) = client() else { return };

    let quota = vt.daily_quota();
    let Answer::Ok((used, allowed)) = quota.answer else {
        panic!("quota: {:?}", quota.answer)
    };
    assert!(allowed > 0 && used <= allowed, "quota {used}/{allowed}");

    let eicar = vt.file(EICAR_SHA256);
    let Answer::Ok(r) = eicar.answer else {
        panic!("eicar: {:?}", eicar.answer)
    };
    assert_eq!(r.sha256, EICAR_SHA256);
    assert!(
        r.stats.malicious >= 20,
        "EICAR detected by {} engines",
        r.stats.malicious
    );
    assert!(r.stats.total() > r.stats.malicious);
    assert!(r.analyzed_at > 1_600_000_000);
    assert!(!r.results.is_empty());

    let unknown = vt.file(NEVER_SEEN);
    assert_eq!(unknown.answer, Answer::NotFound, "{:?}", unknown.error_code);
    assert_eq!(unknown.http_status, Some(404));
}
