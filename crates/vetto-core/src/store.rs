//! D9: reading saved reports. The UI's history and `vetto report` use this.

use std::path::{Path, PathBuf};

use crate::error::{SystemError, SystemErrorCode};
use crate::report::ScanReport;

#[derive(Debug)]
pub struct Saved {
    pub path: PathBuf,
    pub report: ScanReport,
    /// When the file was written; orders scans that started in the same second.
    pub written: Option<std::time::SystemTime>,
}

/// A file in the reports folder that is not a readable report. Listed, never hidden.
#[derive(Debug, PartialEq, Eq)]
pub struct Unreadable {
    pub path: PathBuf,
    pub why: String,
}

#[derive(Debug, Default)]
pub struct Listing {
    /// Newest first.
    pub reports: Vec<Saved>,
    pub unreadable: Vec<Unreadable>,
}

fn io_err(what: &str, dir: &Path, e: &std::io::Error) -> SystemError {
    SystemError::new(SystemErrorCode::IoFailure, format!("{what}: {}", e.kind()))
        .with_path(dir.to_string_lossy())
}

fn read(path: &Path) -> Result<ScanReport, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read: {}", e.kind()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("not a Vetto report: {e}"))
}

/// Every `*.json` in `dir`. A missing folder is an empty history.
pub fn list(dir: &Path) -> Result<Listing, SystemError> {
    let mut out = Listing::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(io_err("cannot open the reports folder", dir, &e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io_err("cannot list the reports folder", dir, &e))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue; // `.json.tmp` files are reports still being written.
        }
        match read(&path) {
            Ok(report) => {
                let written = entry.metadata().and_then(|m| m.modified()).ok();
                out.reports.push(Saved {
                    path,
                    report,
                    written,
                });
            }
            Err(why) => out.unreadable.push(Unreadable { path, why }),
        }
    }
    out.reports.sort_by(|a, b| {
        b.report
            .started_at
            .cmp(&a.report.started_at)
            .then_with(|| b.report.id.cmp(&a.report.id))
    });
    Ok(out)
}

/// The report with this id (as printed by `vetto scan`).
pub fn find(dir: &Path, id: &str) -> Result<Option<Saved>, SystemError> {
    let id = id.trim().to_lowercase();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    Ok(list(dir)?.reports.into_iter().find(|s| s.report.id == id))
}

/// Largest report file [`open`] reads (a report of a huge folder is a few MB).
const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

/// A report file chosen by the user, from any folder (another computer's
/// report, for example). The content is untrusted: it is only parsed.
pub fn open(path: &Path) -> Result<ScanReport, SystemError> {
    let fail = |m: String| {
        SystemError::new(SystemErrorCode::IoFailure, m).with_path(path.to_string_lossy())
    };
    let size = std::fs::metadata(path)
        .map_err(|e| fail(format!("cannot read the report: {}", e.kind())))?
        .len();
    if size > MAX_REPORT_BYTES {
        return Err(fail("the file is too large to be a Vetto report".into()));
    }
    read(path).map_err(fail)
}

pub fn latest(dir: &Path) -> Result<Option<Saved>, SystemError> {
    Ok(list(dir)?.reports.into_iter().next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Outcome, ReportParts, sample_parts};
    use crate::scan::write_report;
    use crate::verdict::Verdict;

    fn parts(id: &str, started: &str) -> ReportParts {
        let mut p = sample_parts();
        p.id = id.into();
        p.started_at = started.into();
        p
    }

    #[test]
    fn lists_newest_first_and_keeps_broken_files_visible() {
        let dir = tempfile::tempdir().unwrap();
        let old = ScanReport::build(
            parts("aaaaaaaa", "2026-12-20T10:00:00Z"),
            Outcome::Completed(Verdict::Suspicious),
        );
        let new = ScanReport::build(
            parts("bbbbbbbb", "2026-12-21T10:00:00Z"),
            Outcome::Cancelled,
        );
        write_report(&old, dir.path()).unwrap();
        write_report(&new, dir.path()).unwrap();
        std::fs::write(dir.path().join("broken.json"), b"{").unwrap();
        std::fs::write(dir.path().join("x.json.tmp"), b"{").unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"x").unwrap();

        let l = list(dir.path()).unwrap();
        let ids: Vec<&str> = l.reports.iter().map(|s| s.report.id.as_str()).collect();
        assert_eq!(ids, ["bbbbbbbb", "aaaaaaaa"]);
        assert_eq!(l.unreadable.len(), 1);
        assert!(l.unreadable[0].path.ends_with("broken.json"));

        assert_eq!(latest(dir.path()).unwrap().unwrap().report.id, "bbbbbbbb");
        assert_eq!(find(dir.path(), "AAAAAAAA").unwrap().unwrap().report, old);
        assert!(find(dir.path(), "cccccccc").unwrap().is_none());
        assert!(find(dir.path(), "..\\x").unwrap().is_none());
    }

    #[test]
    fn open_reads_a_report_from_anywhere_and_refuses_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let r = ScanReport::build(
            parts("dddddddd", "2026-12-21T10:00:00Z"),
            Outcome::Completed(Verdict::Suspicious),
        );
        let p = write_report(&r, dir.path()).unwrap();
        assert_eq!(open(&p).unwrap(), r);
        let bad = dir.path().join("other.json");
        std::fs::write(&bad, b"{\"hello\": 1}").unwrap();
        let e = open(&bad).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::IoFailure);
        assert!(e.message.contains("not a Vetto report"));
        assert!(open(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn missing_folder_is_an_empty_history() {
        let dir = tempfile::tempdir().unwrap();
        let l = list(&dir.path().join("nope")).unwrap();
        assert!(l.reports.is_empty() && l.unreadable.is_empty());
        assert!(latest(&dir.path().join("nope")).unwrap().is_none());
    }
}
