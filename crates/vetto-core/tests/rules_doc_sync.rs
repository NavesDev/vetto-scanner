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

#[test]
fn fp_categories_match() {
    let doc: Vec<String> = doc_value("FP_CATEGORIES")
        .split(',')
        .map(|s| s.trim().trim_matches('`').to_owned())
        .collect();
    assert_eq!(doc, rules::FP_CATEGORIES);
}

#[test]
fn oem_group_members_are_in_the_doc() {
    for (_, members) in rules::OEM_GROUPS {
        for m in *members {
            assert!(
                DOC.contains(m),
                "{m} missing from the OEM group list in docs/verdict-rules.md"
            );
        }
    }
}

#[test]
fn label_tokens_match() {
    for (row, tokens) in [
        ("specific_malware", rules::SPECIFIC_MALWARE_TOKENS),
        ("crack_tool", rules::CRACK_TOOL_TOKENS),
        ("pua", rules::PUA_TOKENS),
        ("packer", rules::PACKER_TOKENS),
    ] {
        let doc: Vec<String> = doc_value(row)
            .split(',')
            .map(|s| s.trim().trim_matches('`').to_owned())
            .collect();
        assert_eq!(doc, tokens, "{row}");
    }
}

#[test]
fn informative_gaps_match() {
    let doc: Vec<String> = doc_value("INFORMATIVE_GAPS")
        .split(',')
        .map(|s| s.trim().trim_matches('`').to_owned())
        .collect();
    assert_eq!(doc, rules::INFORMATIVE_GAPS);
}
