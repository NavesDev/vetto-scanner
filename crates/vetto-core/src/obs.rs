//! Scan log (observability): one JSON object per line, one file per scan,
//! next to the reports (`logs\<report id>.log`). It says where the time went
//! and what each engine process did, so a slow or failed scan can be explained.
//!
//! What it never holds: the VirusTotal key or any URL (the quota URL contains
//! the key). Paths and engine output are local data and are kept, cut short.
//!
//! One scan runs at a time (the app and the CLI enforce it), so the sink is a
//! process-wide slot. With no sink, events cost a lock and nothing else.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{Map, Value, json};

struct Sink {
    out: BufWriter<File>,
    started: Instant,
    /// The first write error; the log stops there and the scan reports it.
    failed: Option<String>,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// Longest text kept from engine output in one event.
pub const MAX_TEXT: usize = 600;

/// Opens the log for a new scan (closing any earlier one).
pub fn start(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = File::create(path)?;
    let mut slot = SINK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = Some(Sink {
        out: BufWriter::new(file),
        started: Instant::now(),
        failed: None,
    });
    Ok(())
}

/// Writes one event: `{"ms":…, "event":kind, …fields}`. `fields` should be a
/// JSON object; anything else is stored under `"value"`.
pub fn event(kind: &str, fields: Value) {
    let mut slot = SINK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(sink) = slot.as_mut() else { return };
    if sink.failed.is_some() {
        return;
    }
    let mut obj = Map::new();
    obj.insert(
        "ms".into(),
        json!(sink.started.elapsed().as_millis() as u64),
    );
    obj.insert("event".into(), json!(kind));
    match fields {
        Value::Object(m) => obj.extend(m),
        Value::Null => {}
        other => {
            obj.insert("value".into(), other);
        }
    }
    let line = Value::Object(obj).to_string();
    // Flushed per line: a scan that hangs or is killed still leaves its log.
    if let Err(e) = writeln!(sink.out, "{line}").and_then(|()| sink.out.flush()) {
        sink.failed = Some(e.to_string());
    }
}

/// Closes the log. Returns the write error that stopped it, if any.
pub fn finish() -> Option<String> {
    let mut slot = SINK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sink = slot.take()?;
    if sink.failed.is_none()
        && let Err(e) = sink.out.flush()
    {
        sink.failed = Some(e.to_string());
    }
    sink.failed
}

/// The start of `bytes` as text, cut to [`MAX_TEXT`] characters.
pub fn text(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim();
    match s.char_indices().nth(MAX_TEXT) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_owned(),
    }
}

/// Keeps the newest `keep` `.log` files in `dir`, deleting older ones. These
/// are Vetto's own logs, never a checked file. Returns what could not be removed.
pub fn prune(dir: &Path, keep: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return problems,
        Err(e) => {
            problems.push(format!("cannot list {}: {e}", dir.display()));
            return problems;
        }
    };
    let mut logs: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    // Names start with a UTC timestamp, so name order is age order.
    logs.sort();
    let extra = logs.len().saturating_sub(keep);
    for old in &logs[..extra] {
        if let Err(e) = std::fs::remove_file(old) {
            problems.push(format!("cannot remove old log {}: {e}", old.display()));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_json_lines_and_prunes_old_logs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("20260101T000000Z-a.log");
        start(&path).unwrap();
        event("unit_test_event", json!({ "files": 3 }));
        assert_eq!(finish(), None);
        // Other tests may log while this one runs: look for our line only.
        let body = std::fs::read_to_string(&path).unwrap();
        let line = body
            .lines()
            .find(|l| l.contains("unit_test_event"))
            .unwrap();
        let v: Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["files"], 3);
        assert!(v["ms"].is_u64());

        for n in 2..=4 {
            std::fs::write(dir.path().join(format!("2026010{n}T000000Z-a.log")), "").unwrap();
        }
        assert!(prune(dir.path(), 2).is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn text_is_cut_short() {
        let long = "x".repeat(MAX_TEXT + 10);
        let t = text(long.as_bytes());
        assert_eq!(t.chars().count(), MAX_TEXT + 1);
        assert_eq!(text(b"  ok \n"), "ok");
    }
}
