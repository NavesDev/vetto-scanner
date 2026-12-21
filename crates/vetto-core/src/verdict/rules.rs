//! D5: every threshold. Mirrors `docs/verdict-rules.md`; a test keeps them in sync.
//! Changing a value means changing the doc too and bumping [`RULES_VERSION`].

/// Recorded in every report as `rulesVersion`.
pub const RULES_VERSION: &str = "0.1.0-provisional";

/// `specific_malware` labels from at least this many independent groups → dangerous.
pub const DANGEROUS_SPECIFIC_GROUPS: u32 = 2;

/// At least this many independent malicious groups → dangerous,
/// unless more than half of the labels are `crack_tool`.
pub const DANGEROUS_BROAD_GROUPS: u32 = 20;

/// A sandbox `malicious` verdict plus one `specific_malware` group → dangerous.
pub const DANGEROUS_SANDBOX: bool = true;

/// "Probable false positive" needs at most this many independent groups.
pub const FP_MAX_GROUPS: u32 = 2;
