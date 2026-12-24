//! Runs the ClamAV adapter against a real `clamscan.exe`.
//!
//! Needs `VETTO_CLAMAV_DIR` pointing at a folder with `clamscan.exe`; without it
//! the tests print a note and pass. They never use EICAR or the official
//! database: a harmless file is detected through a test signature (`.hdb`)
//! written at run time, so Defender has nothing to remove.

#![allow(clippy::panic, clippy::unwrap_used)] // test helpers

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use vetto_core::engines::FileOutcome;
use vetto_core::engines::clamav::{ClamavConfig, scan};
use vetto_core::error::{GapReason, Interrupt, SystemErrorCode};

const SAMPLE: &[u8] = b"vetto harmless test sample";

fn clamscan() -> Option<PathBuf> {
    let dir = std::env::var_os("VETTO_CLAMAV_DIR")?;
    let exe = PathBuf::from(dir).join("clamscan.exe");
    exe.is_file().then_some(exe)
}

macro_rules! need_clamav {
    () => {
        match clamscan() {
            Some(exe) => exe,
            None => {
                eprintln!("skipped: set VETTO_CLAMAV_DIR to run against a real clamscan.exe");
                return;
            }
        }
    };
}

fn md5_hex(data: &[u8]) -> String {
    // Small dependency-free MD5 for the test signature (RFC 1321).
    let s: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32)
        .collect();
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(s[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    [a0, b0, c0, d0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Lab {
    _dir: tempfile::TempDir,
    root: PathBuf,
    cfg: ClamavConfig,
}

fn lab(exe: PathBuf) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let db = root.join("db");
    fs::create_dir_all(&db).unwrap();
    fs::write(
        db.join("vetto-test.hdb"),
        format!("{}:{}:Vetto.Test.Sample\n", md5_hex(SAMPLE), SAMPLE.len()),
    )
    .unwrap();
    let mut cfg = ClamavConfig::new(exe, db);
    // Several workers, as the Balanced preset uses.
    cfg.workers = 3;
    Lab {
        _dir: dir,
        root,
        cfg,
    }
}

fn file(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    fs::write(&p, data).unwrap();
    p
}

#[test]
fn md5_is_correct() {
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
}

#[test]
fn detects_clean_and_sample_with_hard_names() {
    let exe = need_clamav!();
    let l = lab(exe);
    let sample = file(&l.root.join("ação com espaço"), "amostra ü.bin", SAMPLE);
    let clean = file(&l.root, "readme.txt", b"hello");
    let hostile = file(
        &l.root,
        "x & y; $(z) 'q'.txt",
        b"hostile name, harmless content",
    );
    let mut deep = l.root.join("longo");
    while deep.as_os_str().len() < 280 {
        deep = deep.join("pasta comprida de tradução");
    }
    let long = file(&deep, "fundo.bin", SAMPLE);

    let r = scan(
        &l.cfg,
        &[sample.clone(), clean.clone(), hostile.clone(), long.clone()],
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    assert_eq!(
        r.results[&sample],
        FileOutcome::Detected {
            label: "Vetto.Test.Sample.UNOFFICIAL".into()
        }
    );
    assert_eq!(
        r.results[&long],
        FileOutcome::Detected {
            label: "Vetto.Test.Sample.UNOFFICIAL".into()
        }
    );
    assert_eq!(r.results[&clean], FileOutcome::Clean);
    assert_eq!(r.results[&hostile], FileOutcome::Clean);
}

#[test]
fn over_the_limit_is_a_gap() {
    let exe = need_clamav!();
    let mut l = lab(exe);
    l.cfg.max_size_mib = 1;
    let big = file(&l.root, "big.bin", &vec![0x5a; 3 << 20]);
    let r = scan(
        &l.cfg,
        std::slice::from_ref(&big),
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    assert!(matches!(
        &r.results[&big],
        FileOutcome::Gap {
            reason: GapReason::TooLarge,
            ..
        }
    ));
}

#[test]
fn unreadable_file_is_a_gap() {
    let exe = need_clamav!();
    let l = lab(exe);
    let locked = file(&l.root, "locked.txt", b"x");
    let user = std::env::var("USERNAME").unwrap();
    let deny = std::process::Command::new("icacls")
        .arg(&locked)
        .args(["/deny", &format!("{user}:(R)")])
        .output()
        .unwrap();
    assert!(deny.status.success());
    let r = scan(
        &l.cfg,
        std::slice::from_ref(&locked),
        &AtomicBool::new(false),
        &|_, _| {},
    );
    let undo = std::process::Command::new("icacls")
        .arg(&locked)
        .args(["/remove:d", &user])
        .output()
        .unwrap();
    assert!(undo.status.success());
    assert!(matches!(
        &r.unwrap().results[&locked],
        FileOutcome::Gap {
            reason: GapReason::AccessDenied,
            ..
        }
    ));
}

#[test]
fn vanished_file_is_a_gap() {
    let exe = need_clamav!();
    let l = lab(exe);
    let gone = l.root.join("gone.bin");
    let r = scan(
        &l.cfg,
        std::slice::from_ref(&gone),
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    assert!(matches!(
        &r.results[&gone],
        FileOutcome::Gap {
            reason: GapReason::RemovedDuringScan,
            ..
        }
    ));
}

#[test]
fn corrupt_database_stops_the_scan() {
    let exe = need_clamav!();
    let l = lab(exe);
    fs::write(l.cfg.database.join("broken.cvd"), b"not a database").unwrap();
    let f = file(&l.root, "a.txt", b"a");
    match scan(&l.cfg, &[f], &AtomicBool::new(false), &|_, _| {}) {
        Err(Interrupt::Failed(e)) => assert!(
            matches!(
                e.code,
                SystemErrorCode::ClamavDatabaseInvalid | SystemErrorCode::EngineUnexpectedOutput
            ),
            "{e:?}"
        ),
        other => panic!("expected a system error, got {other:?}"),
    }
}
