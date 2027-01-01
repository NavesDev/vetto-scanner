//! D9: the scan report. Mirrors `docs/report-schema.json` (`schemaVersion: 1`);
//! tests validate serialized reports against that schema.

use serde::{Deserialize, Serialize};

use crate::error::{EngineId, GapReason, Severity, SystemError, SystemErrorCode};
use crate::verdict::Verdict;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Completed,
    Error,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Simple,
    Composite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    Completed,
    Partial,
    NotConfigured,
    Offline,
    QuotaExhausted,
    Failed,
    Cancelled,
    /// Turned off in the settings.
    Off,
}

/// Which files ClamAV checks. Defender checks every file either way; a file
/// left out by this setting is not a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClamavScope {
    #[default]
    All,
    /// Executables, scripts and archives: where malware hides, and quick to read.
    Executables,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineReport {
    pub status: EngineStatus,
    /// ClamAV only: which files it was set to check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ClamavScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_date: Option<String>,
    /// How long the engine ran, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Ok,
    NotFound,
    Retry,
    QuotaExhausted,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VtAttempt {
    pub sha256: String,
    pub attempt: u8,
    pub at: String,
    pub http_status: Option<u16>,
    pub error_code: Option<String>,
    pub outcome: AttemptOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VtQuota {
    pub daily_used: u32,
    pub daily_allowed: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirusTotalReport {
    pub status: EngineStatus,
    pub lookups: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<VtQuota>,
    pub attempts: Vec<VtAttempt>,
    /// How long the engine ran, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engines {
    pub clamav: EngineReport,
    pub defender: EngineReport,
    pub virustotal: VirusTotalReport,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub files: u64,
    pub unique_files: u64,
    pub scanned: u64,
    pub not_scanned: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    Valid,
    Unsigned,
    Invalid,
    Altered,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    ProbableFalsePositive,
    CrackBehaviour,
    OldAnalysis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonSource {
    Clamav,
    Defender,
    Virustotal,
    Static,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCategory {
    SpecificMalware,
    CrackTool,
    Pua,
    Packer,
    Generic,
    TypeMismatch,
    DoubleExtension,
    HiddenExecutable,
    Protector,
    SignatureBroken,
    SystemDllOutOfPlace,
    SteamEmulator,
    Unsigned,
    SignedKnownPublisher,
    SandboxMalicious,
    RemovedByDefender,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reason {
    pub source: ReasonSource,
    pub category: ReasonCategory,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub independent_groups: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub analyzed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_paths: Vec<String>,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub real_type: Option<String>,
    pub verdict: Verdict,
    pub signature: Signature,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
    pub reasons: Vec<Reason>,
    /// What each engine said about this file. Absent in reports made before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<Checks>,
}

/// One engine's answer for one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    /// Checked, nothing reported.
    Clean,
    Detected,
    /// Could not be (fully) checked: see `gaps`.
    Gap,
    /// VirusTotal only: the hash was never seen.
    Unknown,
    /// Not checked: left out by a setting, not looked up, or the scan stopped first.
    NotChecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Checks {
    pub clamav: Check,
    pub defender: Check,
    pub virustotal: Check,
    /// VirusTotal engines that flagged the file, out of `vtTotal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vt_detected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vt_total: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapEngine {
    Clamav,
    Defender,
    Virustotal,
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub path: String,
    pub reason: GapReason,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<GapEngine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Gap {
    /// A gap with the policy's default severity.
    pub fn new(path: impl Into<String>, reason: GapReason) -> Self {
        Self {
            path: path.into(),
            reason,
            severity: reason.severity(),
            engine: None,
            detail: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportError {
    pub code: SystemErrorCode,
    pub message: String,
    pub engine: Option<EngineId>,
    pub path: Option<String>,
}

impl From<&SystemError> for ReportError {
    fn from(e: &SystemError) -> Self {
        Self {
            code: e.code,
            message: e.message.clone(),
            engine: e.engine,
            path: e.path.clone(),
        }
    }
}

/// How a scan ended. The only way to build a report, so a verdict can never
/// coexist with an error (D3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Completed(Verdict),
    Error(SystemError),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub schema_version: u32,
    pub id: String,
    pub vetto_version: String,
    pub rules_version: String,
    pub started_at: String,
    pub finished_at: String,
    pub status: ScanStatus,
    pub mode: Mode,
    pub input: Vec<String>,
    pub engines: Engines,
    pub verdict: Option<Verdict>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub error: Option<ReportError>,
    /// D13: this scan went on from an unfinished one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_from: Option<ResumedFrom>,
}

/// D13: the unfinished scan a resumed one went on from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumedFrom {
    pub id: String,
    pub started_at: String,
    /// Engine answers reused because the file's SHA-256 had not changed.
    pub reused_results: u64,
}

/// Everything a report holds except how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportParts {
    pub id: String,
    pub started_at: String,
    pub finished_at: String,
    pub mode: Mode,
    pub input: Vec<String>,
    pub engines: Engines,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub resumed_from: Option<ResumedFrom>,
}

impl ScanReport {
    pub fn build(parts: ReportParts, outcome: Outcome) -> Self {
        let (status, verdict, error) = match &outcome {
            Outcome::Completed(v) => (ScanStatus::Completed, Some(*v), None),
            Outcome::Error(e) => (ScanStatus::Error, None, Some(ReportError::from(e))),
            Outcome::Cancelled => (ScanStatus::Cancelled, None, None),
        };
        Self {
            schema_version: SCHEMA_VERSION,
            id: parts.id,
            vetto_version: crate::update::VERSION.to_owned(),
            rules_version: crate::verdict::rules::RULES_VERSION.to_owned(),
            started_at: parts.started_at,
            finished_at: parts.finished_at,
            status,
            mode: parts.mode,
            input: parts.input,
            engines: parts.engines,
            verdict,
            summary: parts.summary,
            findings: parts.findings,
            gaps: parts.gaps,
            error,
            resumed_from: parts.resumed_from,
        }
    }

    /// CLI exit code: the verdict's, or 2 for an error. Cancelled → 130 (proposal).
    pub fn exit_code(&self) -> u8 {
        match (self.status, self.verdict) {
            (ScanStatus::Completed, Some(v)) => v.exit_code(),
            (ScanStatus::Cancelled, _) => 130,
            _ => crate::verdict::exit_code::ERROR,
        }
    }
}

#[cfg(test)]
pub(crate) use tests::sample_parts;

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(status: EngineStatus) -> EngineReport {
        EngineReport {
            status,
            scope: None,
            version: None,
            database_date: None,
            duration_ms: None,
        }
    }

    pub(crate) fn sample_parts() -> ReportParts {
        ReportParts {
            id: "7f3a9c21".into(),
            started_at: "2026-12-21T20:00:00Z".into(),
            finished_at: "2026-12-21T20:17:00Z".into(),
            mode: Mode::Composite,
            input: vec!["D:\\Games\\Example".into()],
            engines: Engines {
                clamav: engine(EngineStatus::Completed),
                defender: engine(EngineStatus::Completed),
                virustotal: VirusTotalReport {
                    status: EngineStatus::QuotaExhausted,
                    lookups: 3,
                    quota: Some(VtQuota {
                        daily_used: 500,
                        daily_allowed: 500,
                    }),
                    attempts: vec![VtAttempt {
                        sha256: "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f"
                            .into(),
                        attempt: 1,
                        at: "2026-12-21T20:01:00Z".into(),
                        http_status: Some(200),
                        error_code: None,
                        outcome: AttemptOutcome::Ok,
                    }],
                    duration_ms: Some(61_000),
                },
            },
            summary: Summary {
                files: 412,
                unique_files: 390,
                scanned: 377,
                not_scanned: 13,
            },
            findings: vec![Finding {
                path: "OnlineFix64.dll".into(),
                other_paths: vec![],
                sha256: "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f".into(),
                size: Some(1_234_567),
                real_type: Some("pe32+_dll".into()),
                verdict: Verdict::Suspicious,
                signature: Signature::Unsigned,
                signer: None,
                observations: vec![Observation::CrackBehaviour],
                reasons: vec![Reason {
                    source: ReasonSource::Virustotal,
                    category: ReasonCategory::CrackTool,
                    label: Some("trojan.crack/kepavll".into()),
                    detected: Some(39),
                    total: Some(66),
                    independent_groups: Some(17),
                    detail: None,
                    analyzed_at: "2026-12-21T00:16:55Z".into(),
                }],
                checks: Some(Checks {
                    clamav: Check::Clean,
                    defender: Check::Detected,
                    virustotal: Check::Detected,
                    vt_detected: Some(39),
                    vt_total: Some(66),
                }),
            }],
            gaps: vec![Gap::new(
                "Content\\Paks\\pakchunk0.pak",
                GapReason::TooLarge,
            )],
            resumed_from: None,
        }
    }

    #[test]
    fn completed_report_has_verdict_and_no_error() {
        let r = ScanReport::build(sample_parts(), Outcome::Completed(Verdict::Suspicious));
        assert_eq!(r.status, ScanStatus::Completed);
        assert_eq!(r.verdict, Some(Verdict::Suspicious));
        assert!(r.error.is_none());
        assert_eq!(r.exit_code(), 10);
    }

    #[test]
    fn error_report_keeps_progress_but_has_no_verdict() {
        let e = SystemError::new(SystemErrorCode::EngineCrashed, "clamscan exited 0xC0000005")
            .with_engine(EngineId::Clamav);
        let r = ScanReport::build(sample_parts(), Outcome::Error(e));
        assert_eq!(r.status, ScanStatus::Error);
        assert_eq!(r.verdict, None);
        assert_eq!(r.findings.len(), 1, "what was already checked is kept");
        assert_eq!(
            r.error.as_ref().map(|e| e.code),
            Some(SystemErrorCode::EngineCrashed)
        );
        assert_eq!(r.exit_code(), 2);
    }

    #[test]
    fn cancelled_report_has_no_verdict() {
        let r = ScanReport::build(sample_parts(), Outcome::Cancelled);
        assert_eq!(r.verdict, None);
        assert_eq!(r.exit_code(), 130);
    }

    #[test]
    fn report_round_trips_through_json() {
        let r = ScanReport::build(sample_parts(), Outcome::Completed(Verdict::Suspicious));
        let text = serde_json::to_string(&r).unwrap();
        let back: ScanReport = serde_json::from_str(&text).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn hostile_file_names_are_escaped_in_json() {
        let mut parts = sample_parts();
        parts.findings[0].path = "evil\"\n\u{1b}[31m; rm -rf.dll".into();
        let r = ScanReport::build(parts, Outcome::Completed(Verdict::Suspicious));
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains('\n'));
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains(r#"evil\"\n\u001b[31m"#));
    }
}
