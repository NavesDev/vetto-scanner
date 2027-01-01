//! Runs the Defender adapter against the real `MpCmdRun.exe`.
//!
//! Only clean and missing files: a detection would need EICAR, which makes
//! Defender alert the user and remove the file. Detections are covered by
//! recorded output in `engines/defender.rs`. Skipped when MpCmdRun is absent.

#![allow(clippy::panic, clippy::unwrap_used)] // test helpers

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use vetto_core::engines::FileOutcome;
use vetto_core::engines::defender::{DefenderConfig, scan};
use vetto_core::error::GapReason;

fn cfg() -> Option<DefenderConfig> {
    let c = DefenderConfig::default();
    if c.mpcmdrun.is_file() {
        Some(c)
    } else {
        eprintln!("skipped: MpCmdRun.exe not found");
        None
    }
}

#[test]
fn clean_files_with_hard_names_and_a_vanished_file() {
    let Some(cfg) = cfg() else { return };
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("readme.txt");
    fs::write(&plain, b"hello").unwrap();
    let accents = dir.path().join("ação com espaço");
    fs::create_dir_all(&accents).unwrap();
    let accented = accents.join("arq ü & x; $(y).txt");
    fs::write(&accented, b"harmless").unwrap();
    let mut deep = dir.path().join("longo");
    while deep.as_os_str().len() < 280 {
        deep = deep.join("pasta comprida de tradução");
    }
    fs::create_dir_all(&deep).unwrap();
    let long = deep.join("fundo.txt");
    fs::write(&long, b"x").unwrap();
    let gone = dir.path().join("gone.bin");

    let files: Vec<PathBuf> = vec![plain.clone(), accented.clone(), long.clone(), gone.clone()];
    let r = scan(&cfg, &files, &AtomicBool::new(false), &|_, _| {}).unwrap();
    assert_eq!(r.results[&plain], FileOutcome::Clean);
    assert_eq!(r.results[&accented], FileOutcome::Clean);
    assert_eq!(r.results[&long], FileOutcome::Clean);
    assert!(matches!(
        &r.results[&gone],
        FileOutcome::Gap {
            reason: GapReason::RemovedDuringScan,
            ..
        }
    ));
}
