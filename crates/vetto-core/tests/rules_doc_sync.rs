//! D5: `docs/verdict-rules.md` and `verdict/rules.rs` must agree.

#![allow(clippy::panic)] // test helper

use vetto_core::verdict::rules;

const DOC: &str = include_str!("../../../docs/verdict-rules.md");

/// Finds the value in a table row like "| `NAME` | `value` | ... |".
fn doc_value(name: &str) -> String {
    let needle = format!("| `{name}` |");
    let line = DOC
        .lines()
        .find(|l| l.starts_with(&needle))
        .unwrap_or_else(|| panic!("{name} missing from docs/verdict-rules.md"));
    line[needle.len()..]
        .split('|')
        .next()
        .map(|s| s.trim().trim_matches('`').to_owned())
        .unwrap_or_default()
}

#[test]
fn rules_version_matches() {
    let header = format!("**Rules version: `{}`.**", rules::RULES_VERSION);
    assert!(DOC.contains(&header), "doc header should read {header}");
}

#[test]
fn thresholds_match() {
    assert_eq!(
        doc_value("DANGEROUS_SPECIFIC_GROUPS"),
        rules::DANGEROUS_SPECIFIC_GROUPS.to_string()
    );
    assert_eq!(
        doc_value("DANGEROUS_BROAD_GROUPS"),
        rules::DANGEROUS_BROAD_GROUPS.to_string()
    );
    assert_eq!(
        doc_value("DANGEROUS_SANDBOX"),
        rules::DANGEROUS_SANDBOX.to_string()
    );
    assert_eq!(doc_value("FP_MAX_GROUPS"), rules::FP_MAX_GROUPS.to_string());
}
