//! D6: the parts of `GET /files/{sha256}` the verdict uses. Required fields
//! missing → invalid response (system error). Optional fields missing → no
//! information, never a signal.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisStats {
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    #[serde(default)]
    pub timeout: u32,
    #[serde(default)]
    pub failure: u32,
    #[serde(rename = "type-unsupported", default)]
    pub type_unsupported: u32,
}

impl AnalysisStats {
    /// Engines that gave an answer: the "66" in "39 of 66".
    pub fn total(&self) -> u32 {
        self.malicious + self.suspicious + self.undetected + self.harmless
    }

    /// Engines that could not analyse the file: a gap, not "clean".
    pub fn engine_gaps(&self) -> u32 {
        self.timeout + self.failure + self.type_unsupported
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineResult {
    pub category: String,
    #[serde(default)]
    pub result: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReport {
    pub sha256: String,
    pub stats: AnalysisStats,
    /// Per antivirus, for grouping engines that share a signature base.
    pub results: BTreeMap<String, EngineResult>,
    /// Unix seconds.
    pub analyzed_at: i64,
    pub threat_label: Option<String>,
    /// `popular_threat_classification.popular_threat_category`: (name, count).
    pub threat_categories: Vec<(String, u32)>,
    /// Sandboxes that judged the file malicious, and how many judged it at all.
    pub sandbox_malicious: Vec<String>,
    pub sandboxes: usize,
}

#[derive(Deserialize)]
struct Envelope {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    id: String,
    attributes: Attributes,
}

#[derive(Deserialize)]
struct Attributes {
    last_analysis_stats: AnalysisStats,
    last_analysis_results: BTreeMap<String, EngineResult>,
    last_analysis_date: i64,
    #[serde(default)]
    popular_threat_classification: Option<Ptc>,
    #[serde(default)]
    sandbox_verdicts: Option<BTreeMap<String, Sandbox>>,
}

#[derive(Deserialize)]
struct Ptc {
    #[serde(default)]
    suggested_threat_label: Option<String>,
    #[serde(default)]
    popular_threat_category: Vec<Count>,
}

#[derive(Deserialize)]
struct Count {
    value: String,
    count: u32,
}

#[derive(Deserialize)]
struct Sandbox {
    category: String,
}

/// Parses a 200 body for `sha256`. The id must be that hash.
pub fn parse_file_report(body: &str, sha256: &str) -> Result<FileReport, String> {
    let env: Envelope =
        serde_json::from_str(body).map_err(|e| format!("invalid file report: {e}"))?;
    if !env.data.id.eq_ignore_ascii_case(sha256) {
        return Err("file report is for another hash".into());
    }
    let a = env.data.attributes;
    let (threat_label, threat_categories) = match a.popular_threat_classification {
        Some(p) => (
            p.suggested_threat_label,
            p.popular_threat_category
                .into_iter()
                .map(|c| (c.value, c.count))
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    let sandboxes = a.sandbox_verdicts.unwrap_or_default();
    Ok(FileReport {
        sha256: sha256.to_lowercase(),
        stats: a.last_analysis_stats,
        results: a.last_analysis_results,
        analyzed_at: a.last_analysis_date,
        threat_label,
        threat_categories,
        sandbox_malicious: sandboxes
            .iter()
            .filter(|(_, s)| s.category == "malicious")
            .map(|(n, _)| n.clone())
            .collect(),
        sandboxes: sandboxes.len(),
    })
}

/// `GET /users/{key}/overall_quotas` → (daily used, daily allowed).
pub fn parse_daily_quota(body: &str) -> Result<(u32, u32), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid quota response: {e}"))?;
    let user = &v["data"]["api_requests_daily"]["user"];
    let n = |k: &str| user[k].as_u64().and_then(|x| u32::try_from(x).ok());
    match (n("used"), n("allowed")) {
        (Some(used), Some(allowed)) => Ok((used, allowed)),
        _ => Err("quota response without daily used/allowed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../../../tests/fixtures/virustotal/onlinefix64.json");
    const HASH: &str = "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f";

    #[test]
    fn parses_the_fields_the_verdict_needs() {
        let r = parse_file_report(FIXTURE, HASH).unwrap();
        assert_eq!(r.stats.malicious, 39);
        assert_eq!(r.stats.total(), 66);
        assert_eq!(r.stats.engine_gaps(), 4);
        assert_eq!(r.analyzed_at, 1_797_812_215);
        assert_eq!(r.threat_label.as_deref(), Some("trojan.crack/kepavll"));
        assert_eq!(r.threat_categories[0], ("trojan".to_owned(), 13));
        assert_eq!(r.sandbox_malicious.len(), 1);
        assert_eq!(r.sandboxes, 2);
        assert_eq!(
            r.results["BitDefender"].result.as_deref(),
            Some("Gen:Variant.Crack.Kepavll.12")
        );
    }

    #[test]
    fn optional_fields_may_be_missing() {
        let body = r#"{"data":{"id":"ab","attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":60,"harmless":0},"last_analysis_results":{},"last_analysis_date":1}}}"#;
        let r = parse_file_report(body, "AB").unwrap();
        assert_eq!(r.threat_label, None);
        assert!(r.sandbox_malicious.is_empty());
        assert_eq!(r.stats.engine_gaps(), 0);
    }

    #[test]
    fn required_fields_missing_is_invalid() {
        let body = r#"{"data":{"id":"ab","attributes":{"last_analysis_results":{},"last_analysis_date":1}}}"#;
        assert!(parse_file_report(body, "ab").is_err());
        assert!(parse_file_report("not json", "ab").is_err());
    }

    #[test]
    fn report_for_another_hash_is_invalid() {
        assert!(parse_file_report(FIXTURE, "00").is_err());
    }

    #[test]
    fn daily_quota() {
        let body = r#"{"data":{"api_requests_daily":{"user":{"used":312,"allowed":500}},"api_requests_hourly":{"user":{"used":1,"allowed":240}}}}"#;
        assert_eq!(parse_daily_quota(body).unwrap(), (312, 500));
        assert!(parse_daily_quota(r#"{"data":{}}"#).is_err());
    }
}
