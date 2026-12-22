//! D5: every threshold. Mirrors `docs/verdict-rules.md`; a test keeps them in sync.
//! Changing a value means changing the doc too and bumping [`RULES_VERSION`].

/// Recorded in every report as `rulesVersion`.
pub const RULES_VERSION: &str = "0.3.0-provisional";

/// `specific_malware` labels from at least this many independent groups → dangerous.
pub const DANGEROUS_SPECIFIC_GROUPS: u32 = 2;

/// At least this many independent malicious groups → dangerous,
/// unless more than half of the labels are `crack_tool`.
pub const DANGEROUS_BROAD_GROUPS: u32 = 20;

/// A sandbox `malicious` verdict plus one `specific_malware` group → dangerous.
pub const DANGEROUS_SANDBOX: bool = true;

/// "Probable false positive" needs at most this many independent groups.
pub const FP_MAX_GROUPS: u32 = 2;

/// "Probable false positive" needs every label in these categories.
pub const FP_CATEGORIES: &[&str] = &["generic", "packer", "pua"];

/// Gaps that are listed but never make a file inconclusive on their own.
/// `vt_engine_gaps`: a few of ~70 engines always skip some types (real case
/// 2026-12-22: a signed notepad.exe, 68 undetected, 1 failure, 4 unsupported).
pub const INFORMATIVE_GAPS: &[&str] = &["vt_engine_gaps"];

/// Engines that ship the same signature base count as one group (versioned
/// with [`RULES_VERSION`]). Names as VirusTotal reports them.
pub const OEM_GROUPS: &[(&str, &[&str])] = &[(
    "bitdefender",
    &[
        "BitDefender",
        "ALYac",
        "eScan",
        "MicroWorld-eScan",
        "GData",
        "Emsisoft",
        "MAX",
        "Arcabit",
        "VIPRE",
        "Trellix (FireEye)",
        "FireEye",
    ],
)];

/// Label tokens per category; the first category with a match wins, in this order.
pub const SPECIFIC_MALWARE_TOKENS: &[&str] = &[
    "stealer",
    "infostealer",
    "ransom",
    "ransomware",
    "rat",
    "backdoor",
    "banker",
    "keylogger",
    "miner",
    "coinminer",
    "redline",
    "lumma",
    "lummastealer",
    "vidar",
    "agenttesla",
    "njrat",
    "asyncrat",
    "pws",
    "trojanspy",
    "spyware",
];
pub const CRACK_TOOL_TOKENS: &[&str] = &[
    "crack", "hacktool", "keygen", "gamehack", "patcher", "kepavll", "risktool",
];
pub const PUA_TOKENS: &[&str] = &["pua", "pup", "adware", "riskware", "bundler", "unwanted"];
pub const PACKER_TOKENS: &[&str] = &["packer", "packed", "vmprotect", "themida", "obfuscated"];
