//! D4: engines. Each adapter turns an external engine's answer into one
//! [`FileOutcome`] per file, or a system error. A file left without an outcome
//! is a system error too: nothing is assumed clean.

pub mod clamav;
pub mod defender;
pub mod freshclam;
pub mod process;
pub mod virustotal;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::error::GapReason;

/// Serialized only in the resume journal (D13), never in the report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileOutcome {
    /// The engine checked the file and reported nothing.
    Clean,
    /// The engine reported this label.
    Detected { label: String },
    /// The engine could not (fully) check the file.
    Gap { reason: GapReason, detail: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineOutput {
    pub results: BTreeMap<PathBuf, FileOutcome>,
}

/// Told after each file or batch: the results just finished, and how many
/// files are done so far. D13 writes them to the resume journal.
pub type Progress<'a> = &'a (dyn Fn(&EngineOutput, usize) + Sync);
