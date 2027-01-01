//! D13: resuming a scan that stopped before the end (power cut, crash,
//! cancel, system error). While a scan runs, every ClamAV and Defender answer
//! is appended to one journal file, keyed by the file's SHA-256. A resumed
//! scan reads every file again (inventory and hashes), reuses an answer only
//! for a file whose SHA-256 is the same, and runs the engines on the rest.
//! VirusTotal answers come back from its own 24-hour cache.
//!
//! The journal is a convenience, like the scan log: when it cannot be
//! written the scan goes on and says so; it never changes a verdict.

use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::engines::{EngineOutput, FileOutcome};
use crate::error::{EngineId, SystemError, SystemErrorCode};
use crate::report::{ClamavScope, Mode};
use crate::scan::Performance;

/// Journal format; a journal of another format cannot be resumed.
pub const FORMAT: u32 = 1;

/// Answers older than this are not reused: Defender's definitions move on.
pub const MAX_AGE_SECS: i64 = 3 * 24 * 60 * 60;

/// How often the journal is pushed to the disk (a power cut loses at most this).
const SYNC_EVERY: Duration = Duration::from_secs(2);

/// What the user asked for, so a resumed scan runs the same way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub inputs: Vec<PathBuf>,
    /// `None` = auto.
    pub mode: Option<Mode>,
    pub offline: bool,
    pub performance: Performance,
    pub clamav_scope: ClamavScope,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "line",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
enum Line {
    Start {
        format: u32,
        id: String,
        started_at: String,
        started_unix: i64,
        vetto: String,
        settings: Settings,
    },
    /// Unique files found by the inventory (the last one counts).
    Files { unique: u64 },
    /// ClamAV's version and database; the results after it were made with it.
    Clamav {
        version: String,
        database: Option<String>,
    },
    Result {
        engine: EngineId,
        sha256: String,
        outcome: FileOutcome,
    },
}

/// A journal read back.
#[derive(Debug, Clone)]
pub struct Saved {
    pub id: String,
    pub started_at: String,
    pub started_unix: i64,
    pub settings: Settings,
    pub unique: Option<u64>,
    /// SHA-256 → (ClamAV database date when it was checked, answer).
    clamav: HashMap<String, (Option<String>, FileOutcome)>,
    /// Database date → ClamAV version.
    clamav_versions: HashMap<Option<String>, String>,
    defender: HashMap<String, FileOutcome>,
}

impl Saved {
    /// ClamAV's answer, only if it was made with this database.
    pub fn clamav(&self, sha256: &str, database: Option<&str>) -> Option<&FileOutcome> {
        let (db, o) = self.clamav.get(sha256)?;
        (database.is_some() && db.as_deref() == database).then_some(o)
    }

    pub fn clamav_version(&self, database: Option<&str>) -> Option<&String> {
        database?;
        self.clamav_versions.get(&database.map(str::to_owned))
    }

    pub fn defender(&self, sha256: &str) -> Option<&FileOutcome> {
        self.defender.get(sha256)
    }

    /// Files Defender has answered for (it checks every file): how far it got.
    pub fn done(&self) -> u64 {
        self.defender.len() as u64
    }

    pub fn expired(&self, now_unix: i64) -> bool {
        now_unix.saturating_sub(self.started_unix) > MAX_AGE_SECS
    }
}

fn unreadable(path: &Path, detail: impl Into<String>) -> SystemError {
    SystemError::new(SystemErrorCode::ResumeUnreadable, detail).with_path(path.to_string_lossy())
}

/// Reads a journal. `Ok(None)` when there is none.
pub fn load(path: &Path) -> Result<Option<Saved>, SystemError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(path, format!("cannot read it: {e}"))),
    };
    let mut lines: Vec<&str> = text.split('\n').collect();
    // The last piece is empty after a final newline, or a line cut short by a
    // power cut: either way it is not a whole line.
    lines.pop();
    let mut it = lines.into_iter().filter(|l| !l.trim().is_empty());
    let first = it
        .next()
        .ok_or_else(|| unreadable(path, "the journal is empty"))?;
    let Ok(Line::Start {
        format,
        id,
        started_at,
        started_unix,
        settings,
        ..
    }) = serde_json::from_str::<Line>(first)
    else {
        return Err(unreadable(path, "the journal does not start with a scan"));
    };
    if format != FORMAT {
        return Err(unreadable(
            path,
            format!("made by another Vetto version (format {format})"),
        ));
    }
    let mut saved = Saved {
        id,
        started_at,
        started_unix,
        settings,
        unique: None,
        clamav: HashMap::new(),
        clamav_versions: HashMap::new(),
        defender: HashMap::new(),
    };
    let mut database: Option<String> = None;
    for (n, l) in it.enumerate() {
        let line: Line = serde_json::from_str(l)
            .map_err(|e| unreadable(path, format!("line {}: {e}", n + 2)))?;
        match line {
            Line::Start { .. } => {
                return Err(unreadable(path, format!("line {}: a second start", n + 2)));
            }
            Line::Files { unique } => saved.unique = Some(unique),
            Line::Clamav {
                version,
                database: db,
            } => {
                saved.clamav_versions.insert(db.clone(), version);
                database = db;
            }
            Line::Result {
                engine: EngineId::Clamav,
                sha256,
                outcome,
            } => {
                saved.clamav.insert(sha256, (database.clone(), outcome));
            }
            Line::Result {
                engine: EngineId::Defender,
                sha256,
                outcome,
            } => {
                saved.defender.insert(sha256, outcome);
            }
            Line::Result { engine, .. } => {
                return Err(unreadable(
                    path,
                    format!("line {}: unexpected engine {engine:?}", n + 2),
                ));
            }
        }
    }
    Ok(Some(saved))
}

/// Deletes the journal after a scan that finished. A missing file is fine.
pub fn clear(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The journal of a running scan. Writing never stops the scan: the first
/// problem is kept for [`Journal::problem`] and later writes are skipped.
pub struct Journal {
    file: Mutex<(BufWriter<std::fs::File>, Instant)>,
    problem: Mutex<Option<String>>,
}

impl Journal {
    /// A new journal for a new scan (replaces any other).
    pub fn start(
        path: &Path,
        id: &str,
        started_at: &str,
        started_unix: i64,
        settings: &Settings,
    ) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = std::fs::File::create(path)?;
        let j = Self::with(file);
        j.write(&Line::Start {
            format: FORMAT,
            id: id.to_owned(),
            started_at: started_at.to_owned(),
            started_unix,
            vetto: crate::update::VERSION.to_owned(),
            settings: settings.clone(),
        });
        j.sync();
        match j.problem() {
            Some(p) => Err(std::io::Error::other(p)),
            None => Ok(j),
        }
    }

    /// Goes on writing the journal of the scan being resumed. A line cut short
    /// by the power cut is cut off first, so the next line starts clean.
    pub fn resume(path: &Path) -> std::io::Result<Self> {
        use std::io::Seek;
        let data = std::fs::read(path)?;
        let keep = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.set_len(keep as u64)?;
        file.seek(std::io::SeekFrom::End(0))?;
        Ok(Self::with(file))
    }

    fn with(file: std::fs::File) -> Self {
        Self {
            file: Mutex::new((BufWriter::new(file), Instant::now())),
            problem: Mutex::new(None),
        }
    }

    pub fn problem(&self) -> Option<String> {
        self.problem.lock().ok().and_then(|p| p.clone())
    }

    fn fail(&self, what: String) {
        if let Ok(mut p) = self.problem.lock()
            && p.is_none()
        {
            *p = Some(what);
        }
    }

    fn write(&self, line: &Line) {
        if self.problem().is_some() {
            return;
        }
        let text = match serde_json::to_string(line) {
            Ok(t) => t,
            Err(e) => return self.fail(format!("cannot save progress: {e}")),
        };
        let Ok(mut f) = self.file.lock() else {
            return self.fail("cannot save progress: journal lock poisoned".to_owned());
        };
        let r = writeln!(f.0, "{text}").and_then(|()| f.0.flush());
        let r = r.and_then(|()| {
            if f.1.elapsed() >= SYNC_EVERY {
                f.1 = Instant::now();
                f.0.get_ref().sync_data()
            } else {
                Ok(())
            }
        });
        drop(f);
        if let Err(e) = r {
            self.fail(format!("cannot save progress: {e}"));
        }
    }

    /// Pushes everything to the disk now.
    pub fn sync(&self) {
        let r = match self.file.lock() {
            Ok(mut f) => f.0.flush().and_then(|()| f.0.get_ref().sync_data()),
            Err(_) => return,
        };
        if let Err(e) = r {
            self.fail(format!("cannot save progress: {e}"));
        }
    }

    pub fn files(&self, unique: u64) {
        self.write(&Line::Files { unique });
    }

    pub fn clamav(&self, version: &str, database: Option<&str>) {
        self.write(&Line::Clamav {
            version: version.to_owned(),
            database: database.map(str::to_owned),
        });
    }

    /// Records an engine's new answers; `sha_of` maps each scanned path to its hash.
    pub fn results(&self, engine: EngineId, out: &EngineOutput, sha_of: &HashMap<PathBuf, String>) {
        for (path, outcome) in &out.results {
            match sha_of.get(path) {
                Some(sha) => self.write(&Line::Result {
                    engine,
                    sha256: sha.clone(),
                    outcome: outcome.clone(),
                }),
                None => self.fail(format!(
                    "cannot save progress: no hash for {}",
                    path.to_string_lossy()
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::GapReason;

    fn settings() -> Settings {
        Settings {
            inputs: vec![PathBuf::from(r"C:\games\x")],
            mode: None,
            offline: false,
            performance: Performance::Balanced,
            clamav_scope: ClamavScope::All,
        }
    }

    fn out(path: &str, o: FileOutcome) -> EngineOutput {
        EngineOutput {
            results: [(PathBuf::from(path), o)].into(),
        }
    }

    #[test]
    fn answers_come_back_by_hash_and_database() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        let sha: HashMap<PathBuf, String> = [
            (PathBuf::from("a"), "aa".to_owned()),
            (PathBuf::from("b"), "bb".to_owned()),
        ]
        .into();
        let j = Journal::start(&p, "id1", "2026-12-24T10:00:00Z", 100, &settings()).unwrap();
        j.files(2);
        j.clamav("ClamAV 1.5.5", Some("2026-12-23T00:00:00Z"));
        j.results(EngineId::Clamav, &out("a", FileOutcome::Clean), &sha);
        j.results(
            EngineId::Defender,
            &out(
                "b",
                FileOutcome::Detected {
                    label: "Trojan:X".to_owned(),
                },
            ),
            &sha,
        );
        assert!(j.problem().is_none());
        drop(j);

        let s = load(&p).unwrap().unwrap();
        assert_eq!(s.id, "id1");
        assert_eq!(s.settings, settings());
        assert_eq!(s.unique, Some(2));
        let db = Some("2026-12-23T00:00:00Z");
        assert_eq!(s.clamav("aa", db), Some(&FileOutcome::Clean));
        // A newer database checks the file again.
        assert_eq!(s.clamav("aa", Some("2026-12-24T00:00:00Z")), None);
        assert_eq!(s.clamav("aa", None), None);
        assert_eq!(
            s.clamav_version(db).map(String::as_str),
            Some("ClamAV 1.5.5")
        );
        assert!(matches!(
            s.defender("bb"),
            Some(FileOutcome::Detected { .. })
        ));
        assert_eq!(s.defender("aa"), None);
        assert_eq!(s.done(), 1);
        assert!(!s.expired(100 + MAX_AGE_SECS));
        assert!(s.expired(101 + MAX_AGE_SECS));
    }

    #[test]
    fn a_line_cut_by_a_power_cut_is_dropped_and_resuming_appends() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        let sha: HashMap<PathBuf, String> = [(PathBuf::from("a"), "aa".to_owned())].into();
        drop(Journal::start(&p, "id1", "t", 1, &settings()).unwrap());
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(br#"{"line":"result","engine":"defender","sha"#)
            .unwrap();
        drop(f);
        assert_eq!(load(&p).unwrap().unwrap().done(), 0);

        let j = Journal::resume(&p).unwrap();
        j.results(
            EngineId::Defender,
            &out(
                "a",
                FileOutcome::Gap {
                    reason: GapReason::TooLarge,
                    detail: "slow".to_owned(),
                },
            ),
            &sha,
        );
        drop(j);
        let s = load(&p).unwrap().unwrap();
        assert!(matches!(s.defender("aa"), Some(FileOutcome::Gap { .. })));
        assert_eq!(s.done(), 1);
    }

    #[test]
    fn a_bad_line_in_the_middle_is_refused_not_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        drop(Journal::start(&p, "id1", "t", 1, &settings()).unwrap());
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{broken\n{\"line\":\"files\",\"unique\":3}\n")
            .unwrap();
        drop(f);
        let e = load(&p).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::ResumeUnreadable);
        assert!(e.message.contains("line 2"));
    }

    #[test]
    fn resume_after_a_clean_cut_keeps_every_answer() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        let sha: HashMap<PathBuf, String> = [
            (PathBuf::from("a"), "aa".to_owned()),
            (PathBuf::from("b"), "bb".to_owned()),
        ]
        .into();
        let j = Journal::start(&p, "id1", "t", 1, &settings()).unwrap();
        j.results(EngineId::Defender, &out("a", FileOutcome::Clean), &sha);
        drop(j);
        let j = Journal::resume(&p).unwrap();
        j.results(EngineId::Defender, &out("b", FileOutcome::Clean), &sha);
        drop(j);
        assert_eq!(load(&p).unwrap().unwrap().done(), 2);
    }

    #[test]
    fn missing_and_bad_journals() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        assert!(load(&p).unwrap().is_none());
        clear(&p).unwrap();
        std::fs::write(&p, "not json\n").unwrap();
        assert_eq!(
            load(&p).unwrap_err().code,
            SystemErrorCode::ResumeUnreadable
        );
        std::fs::write(&p, "").unwrap();
        assert_eq!(
            load(&p).unwrap_err().code,
            SystemErrorCode::ResumeUnreadable
        );
        let other = serde_json::json!({"line":"start","format":99,"id":"x","startedAt":"t","startedUnix":1,"vetto":"9","settings":settings()});
        std::fs::write(&p, format!("{other}\n")).unwrap();
        assert!(load(&p).unwrap_err().message.contains("format 99"));
        clear(&p).unwrap();
        assert!(!p.exists());
    }

    #[test]
    fn a_path_without_a_hash_is_reported_not_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resume.jsonl");
        let j = Journal::start(&p, "id1", "t", 1, &settings()).unwrap();
        j.results(
            EngineId::Clamav,
            &out("zz", FileOutcome::Clean),
            &HashMap::new(),
        );
        assert!(j.problem().unwrap().contains("no hash"));
    }
}
