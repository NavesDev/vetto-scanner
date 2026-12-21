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

#[derive(Debug, Clone, PartialEq, Eq)]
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
