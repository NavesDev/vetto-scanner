//! Vetto core (D1): rules, engines, verdicts, cache and reports.
//! Knows nothing about the CLI or the app. See `docs/architecture.md`.

pub mod clock;
pub mod engines;
pub mod error;
pub mod inventory;
pub mod locations;
pub mod obs;
pub mod platform;
pub mod report;
pub mod resume;
pub mod scan;
pub mod setup;
pub mod store;
pub mod update;
pub mod verdict;

#[cfg(test)]
mod schema_tests {
    //! Every report shape must validate against `docs/report-schema.json` (D9).

    use crate::error::{EngineId, SystemError, SystemErrorCode};
    use crate::report::{Outcome, ScanReport, sample_parts};
    use crate::verdict::Verdict;

    fn validator() -> jsonschema::Validator {
        let text = include_str!("../../../docs/report-schema.json");
        let schema: serde_json::Value = serde_json::from_str(text).unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    pub(crate) fn assert_valid(report: &ScanReport) {
        let v = validator();
        let value = serde_json::to_value(report).unwrap();
        let errors: Vec<String> = v.iter_errors(&value).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "schema errors: {errors:#?}");
    }

    #[test]
    fn completed_report_matches_schema() {
        assert_valid(&ScanReport::build(
            sample_parts(),
            Outcome::Completed(Verdict::Suspicious),
        ));
    }

    #[test]
    fn error_report_matches_schema() {
        let e = SystemError::new(SystemErrorCode::VtNetwork, "dns failure after 3 attempts")
            .with_engine(EngineId::Virustotal);
        assert_valid(&ScanReport::build(sample_parts(), Outcome::Error(e)));
    }

    #[test]
    fn cancelled_report_matches_schema() {
        assert_valid(&ScanReport::build(sample_parts(), Outcome::Cancelled));
    }

    #[test]
    fn schema_rejects_a_verdict_next_to_an_error() {
        let e = SystemError::new(SystemErrorCode::Internal, "x");
        let report = ScanReport::build(sample_parts(), Outcome::Error(e));
        let mut value = serde_json::to_value(&report).unwrap();
        value["verdict"] = serde_json::json!("nothing_found");
        assert!(!validator().is_valid(&value));
    }
}
