//! D6: VirusTotal answers kept for 24 hours, one JSON file per hash in
//! `%LOCALAPPDATA%\Vetto\cache\vt\`. Only found reports are kept (an unknown
//! hash may become known). The cache only saves quota: a broken entry is a
//! miss, and every problem is returned as a warning, never hidden.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::model::FileReport;

pub const MAX_AGE_SECS: i64 = 24 * 60 * 60;

#[derive(Serialize, Deserialize)]
struct Entry {
    fetched_at: i64,
    report: FileReport,
}

pub struct VtCache {
    dir: PathBuf,
}

fn valid_hash(sha: &str) -> bool {
    sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl VtCache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, sha: &str) -> PathBuf {
        self.dir.join(format!("{sha}.json"))
    }

    /// A report fetched less than 24 hours before `now`.
    pub fn get(&self, sha: &str, now: i64, warnings: &mut Vec<String>) -> Option<FileReport> {
        if !valid_hash(sha) {
            return None;
        }
        let p = self.path(sha);
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                warnings.push(format!("VirusTotal cache: cannot read {sha}: {}", e.kind()));
                return None;
            }
        };
        match serde_json::from_slice::<Entry>(&bytes) {
            Ok(e)
                if e.report.sha256 == sha && (0..MAX_AGE_SECS).contains(&(now - e.fetched_at)) =>
            {
                Some(e.report)
            }
            Ok(_) => None,
            Err(e) => {
                warnings.push(format!(
                    "VirusTotal cache: ignoring a broken entry for {sha}: {e}"
                ));
                None
            }
        }
    }

    pub fn put(&self, report: &FileReport, now: i64, warnings: &mut Vec<String>) {
        if !valid_hash(&report.sha256) {
            return;
        }
        let entry = Entry {
            fetched_at: now,
            report: report.clone(),
        };
        let result = std::fs::create_dir_all(&self.dir)
            .and_then(|()| serde_json::to_vec(&entry).map_err(std::io::Error::other))
            .and_then(|json| {
                let p = self.path(&report.sha256);
                let tmp = p.with_extension("json.tmp");
                std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &p))
            });
        if let Err(e) = result {
            warnings.push(format!(
                "VirusTotal cache: cannot save {}: {}",
                report.sha256,
                e.kind()
            ));
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::virustotal::model::parse_file_report;

    const FIXTURE: &str = include_str!("../../../../../tests/fixtures/virustotal/onlinefix64.json");
    const HASH: &str = "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f";

    #[test]
    fn fresh_entries_are_reused_old_ones_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let c = VtCache::new(dir.path().join("vt"));
        let r = parse_file_report(FIXTURE, HASH).unwrap();
        let mut w = Vec::new();
        assert!(c.get(HASH, 1000, &mut w).is_none());
        c.put(&r, 1000, &mut w);
        assert_eq!(
            c.get(HASH, 1000 + MAX_AGE_SECS - 1, &mut w),
            Some(r.clone())
        );
        assert!(c.get(HASH, 1000 + MAX_AGE_SECS, &mut w).is_none());
        assert!(
            c.get(HASH, 999, &mut w).is_none(),
            "an entry from the future is not trusted"
        );
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn broken_entries_are_misses_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let c = VtCache::new(dir.path());
        std::fs::write(dir.path().join(format!("{HASH}.json")), b"{oops").unwrap();
        let mut w = Vec::new();
        assert!(c.get(HASH, 1, &mut w).is_none());
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn odd_hashes_never_touch_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let c = VtCache::new(dir.path());
        let mut w = Vec::new();
        assert!(c.get("../../secrets", 1, &mut w).is_none());
        assert!(c.get(&HASH.to_uppercase(), 1, &mut w).is_none());
    }
}
