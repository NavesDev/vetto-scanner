//! D4: updates the ClamAV database with the bundled FreshClam and Vetto's own
//! `freshclam.conf` (never a system-wide one). Runs only when asked
//! (`vetto engines update`, the app's Update button, first run).

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::process;
use crate::error::{EngineId, Interrupt, SystemError, SystemErrorCode};

#[derive(Debug, Clone)]
pub struct FreshclamConfig {
    pub freshclam: PathBuf,
    pub database: PathBuf,
    /// Written before every run.
    pub config_file: PathBuf,
    pub timeout: Duration,
}

fn fail(msg: impl Into<String>) -> SystemError {
    SystemError::new(SystemErrorCode::ClamavUpdateFailed, msg).with_engine(EngineId::Clamav)
}

/// The config Vetto writes. Paths are quoted so spaces work.
pub fn config_text(database: &std::path::Path) -> String {
    format!(
        "DatabaseDirectory \"{}\"\nDatabaseMirror database.clamav.net\nForeground yes\n",
        database.display()
    )
}

/// Lines worth showing: one per database ("up-to-date" or "updated").
fn summary(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.contains(".cvd") || l.contains(".cld"))
        .filter(|l| l.contains("up-to-date") || l.contains("updated"))
        .map(str::to_owned)
        .collect()
}

/// Last `ERROR:` line, for the message.
fn last_error(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("ERROR:").map(|r| r.trim().to_owned()))
}

pub fn update(cfg: &FreshclamConfig, cancel: &AtomicBool) -> Result<Vec<String>, Interrupt> {
    std::fs::create_dir_all(&cfg.database)
        .map_err(|e| fail(format!("cannot create the database folder: {}", e.kind())))?;
    std::fs::write(&cfg.config_file, config_text(&cfg.database))
        .map_err(|e| fail(format!("cannot write freshclam.conf: {}", e.kind())))?;
    let args: Vec<OsString> = vec![
        format!("--config-file={}", cfg.config_file.display()).into(),
        "--stdout".into(),
    ];
    let out = process::run(EngineId::Clamav, &cfg.freshclam, &args, cfg.timeout, cancel)?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    match out.code {
        Some(0) => {
            let lines = summary(&text);
            if lines.is_empty() {
                return Err(fail("FreshClam finished without reporting any database").into());
            }
            Ok(lines)
        }
        code => Err(fail(match last_error(&text) {
            Some(e) => format!("FreshClam failed: {e}"),
            None => format!("FreshClam failed with exit code {code:?}"),
        })
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured on 2026-12-21.
    const UP_TO_DATE: &str = "ClamAV update process started at Mon Dec 21 19:17:09 2026\n\
daily.cvd database is up-to-date (version: 28218, sigs: 355843, f-level: 90, builder: svc.clamav-publisher)\n\
main.cvd database is up-to-date (version: 63, sigs: 3287027, f-level: 90, builder: tomjudge)\n\
bytecode.cvd database is up-to-date (version: 339, sigs: 80, f-level: 90, builder: nrandolp)\n";

    #[test]
    fn summary_has_one_line_per_database() {
        let s = summary(UP_TO_DATE);
        assert_eq!(s.len(), 3);
        assert!(s[0].starts_with("daily.cvd database is up-to-date"));
    }

    #[test]
    fn error_line_is_kept() {
        let t = "ERROR: Can't connect to port 443 of host database.clamav.net\nERROR: Update failed for database: daily\n";
        assert_eq!(
            last_error(t).as_deref(),
            Some("Update failed for database: daily")
        );
    }

    #[test]
    fn config_quotes_paths() {
        assert_eq!(
            config_text(std::path::Path::new(r"C:\Users\Ana Maria\Vetto\db")),
            "DatabaseDirectory \"C:\\Users\\Ana Maria\\Vetto\\db\"\nDatabaseMirror database.clamav.net\nForeground yes\n"
        );
    }

    #[test]
    fn missing_freshclam_is_an_engine_error() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = FreshclamConfig {
            freshclam: dir.path().join("nope.exe"),
            database: dir.path().join("db"),
            config_file: dir.path().join("freshclam.conf"),
            timeout: Duration::from_secs(5),
        };
        match update(&cfg, &AtomicBool::new(false)) {
            Err(Interrupt::Failed(e)) => assert_eq!(e.code, SystemErrorCode::EngineMissing),
            other => panic!("{other:?}"),
        }
    }
}
