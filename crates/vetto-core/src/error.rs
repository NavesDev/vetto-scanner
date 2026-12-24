//! D3: the two kinds of problem. The closed lists live in `docs/error-policy.md`.
//!
//! A [`Gap`] is the file's fault: the scan continues and the file is recorded as
//! not (fully) checked. A [`SystemError`] is anything else: the scan stops.
//! There is no third option and no catch-all that becomes a gap.

use serde::{Deserialize, Serialize};

/// Why a file could not be (fully) checked. Serialized as `gaps[].reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    PasswordProtected,
    TooLarge,
    ArchiveLimits,
    UnsupportedFormat,
    AccessDenied,
    VtUnknown,
    VtQuotaExhausted,
    VtEngineGaps,
    RemovedDuringScan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl GapReason {
    /// The code in reports and docs (`gaps[].reason`).
    pub const fn code(self) -> &'static str {
        match self {
            Self::PasswordProtected => "password_protected",
            Self::TooLarge => "too_large",
            Self::ArchiveLimits => "archive_limits",
            Self::UnsupportedFormat => "unsupported_format",
            Self::AccessDenied => "access_denied",
            Self::VtUnknown => "vt_unknown",
            Self::VtQuotaExhausted => "vt_quota_exhausted",
            Self::VtEngineGaps => "vt_engine_gaps",
            Self::RemovedDuringScan => "removed_during_scan",
        }
    }

    /// Default severity from the error policy table.
    pub const fn severity(self) -> Severity {
        match self {
            Self::PasswordProtected | Self::AccessDenied | Self::RemovedDuringScan => {
                Severity::High
            }
            Self::TooLarge
            | Self::ArchiveLimits
            | Self::UnsupportedFormat
            | Self::VtUnknown
            | Self::VtQuotaExhausted => Severity::Medium,
            Self::VtEngineGaps => Severity::Low,
        }
    }
}

/// A failure that is not the file's. Serialized as `error.code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemErrorCode {
    EngineMissing,
    EngineCrashed,
    EngineTimeout,
    EngineUnexpectedOutput,
    ClamavDatabaseInvalid,
    DefenderUnavailable,
    IoFailure,
    VtAuth,
    VtClient,
    VtServer,
    VtNetwork,
    VtInvalidResponse,
    ReportWriteFailed,
    ClamavUpdateFailed,
    /// Checking for or downloading a Vetto update failed. Never inside a scan.
    UpdateFailed,
    /// A downloaded update did not match its SHA-256 or signature: not installed.
    UpdateRejected,
    /// The journal of an unfinished scan cannot be read: it cannot be resumed
    /// (D13). Never inside a scan; a new scan replaces the journal.
    ResumeUnreadable,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineId {
    Clamav,
    Defender,
    Virustotal,
}

/// Stops the scan. Carries enough context for the report and the UI.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct SystemError {
    pub code: SystemErrorCode,
    pub message: String,
    pub engine: Option<EngineId>,
    pub path: Option<String>,
}

impl SystemError {
    pub fn new(code: SystemErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            engine: None,
            path: None,
        }
    }

    #[must_use]
    pub fn with_engine(mut self, engine: EngineId) -> Self {
        self.engine = Some(engine);
        self
    }

    /// Sets the engine when there is one (helper tools have none).
    pub fn with_engine_opt(mut self, engine: Option<EngineId>) -> Self {
        if engine.is_some() {
            self.engine = engine;
        }
        self
    }

    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }
}

/// The outcome of classifying any problem: continue with a gap, or stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Gap(GapReason),
    Stop(SystemError),
}

/// Why a stage stopped before finishing: the user cancelled, or a system error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interrupt {
    Cancelled,
    Failed(SystemError),
}

impl From<SystemError> for Interrupt {
    fn from(e: SystemError) -> Self {
        Self::Failed(e)
    }
}

/// Context needed to classify an I/O error on a file being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoContext {
    /// The file existed when the scan started (so `NotFound` means it vanished).
    pub existed_at_start: bool,
}

/// Classifies an I/O error on a file under scan. Only the cases listed in the
/// error policy become gaps; everything else is a system error.
pub fn classify_io(err: &std::io::Error, ctx: IoContext, path: &str) -> Problem {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::PermissionDenied => Problem::Gap(GapReason::AccessDenied),
        ErrorKind::NotFound if ctx.existed_at_start => Problem::Gap(GapReason::RemovedDuringScan),
        _ => Problem::Stop(
            SystemError::new(SystemErrorCode::IoFailure, err.to_string()).with_path(path),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    const EXISTED: IoContext = IoContext {
        existed_at_start: true,
    };

    #[test]
    fn permission_denied_is_a_gap() {
        let p = classify_io(&Error::from(ErrorKind::PermissionDenied), EXISTED, "a");
        assert_eq!(p, Problem::Gap(GapReason::AccessDenied));
    }

    #[test]
    fn vanished_file_is_a_gap() {
        let p = classify_io(&Error::from(ErrorKind::NotFound), EXISTED, "a");
        assert_eq!(p, Problem::Gap(GapReason::RemovedDuringScan));
    }

    #[test]
    fn file_that_never_existed_stops_the_scan() {
        let ctx = IoContext {
            existed_at_start: false,
        };
        let p = classify_io(&Error::from(ErrorKind::NotFound), ctx, "a");
        assert!(matches!(p, Problem::Stop(e) if e.code == SystemErrorCode::IoFailure));
    }

    #[test]
    fn any_other_io_error_stops_the_scan() {
        for kind in [
            ErrorKind::Other,
            ErrorKind::UnexpectedEof,
            ErrorKind::InvalidData,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
        ] {
            let p = classify_io(&Error::from(kind), EXISTED, "C:\\x");
            match p {
                Problem::Stop(e) => {
                    assert_eq!(e.code, SystemErrorCode::IoFailure);
                    assert_eq!(e.path.as_deref(), Some("C:\\x"));
                }
                Problem::Gap(g) => panic!("{kind:?} became gap {g:?}"),
            }
        }
    }

    #[test]
    fn severities_match_the_policy() {
        assert_eq!(GapReason::AccessDenied.severity(), Severity::High);
        assert_eq!(GapReason::TooLarge.severity(), Severity::Medium);
        assert_eq!(GapReason::VtEngineGaps.severity(), Severity::Low);
    }

    #[test]
    fn gap_code_matches_serde() {
        use GapReason::*;
        for g in [
            PasswordProtected,
            TooLarge,
            ArchiveLimits,
            UnsupportedFormat,
            AccessDenied,
            VtUnknown,
            VtQuotaExhausted,
            VtEngineGaps,
            RemovedDuringScan,
        ] {
            assert_eq!(
                serde_json::to_value(g).unwrap(),
                serde_json::Value::from(g.code())
            );
        }
    }

    #[test]
    fn codes_serialize_as_in_the_schema() {
        let j = serde_json::to_string(&SystemErrorCode::ClamavDatabaseInvalid).unwrap();
        assert_eq!(j, "\"clamav_database_invalid\"");
        let j = serde_json::to_string(&GapReason::VtQuotaExhausted).unwrap();
        assert_eq!(j, "\"vt_quota_exhausted\"");
    }
}
