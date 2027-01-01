//! D5: one file's verdict from what the engines and the static checks said.
//! Deterministic, no score: each signal maps to a verdict through the table in
//! `docs/verdict-rules.md`, and the highest one wins. A gap means the file is
//! at best inconclusive.

use std::collections::{BTreeMap, BTreeSet};

use super::{Verdict, combine, rules};
use crate::clock::rfc3339;
use crate::engines::FileOutcome;
use crate::engines::virustotal::Lookup;
use crate::engines::virustotal::model::FileReport;
use crate::error::GapReason;
use crate::report::{GapEngine, Observation, Reason, ReasonCategory, ReasonSource, Signature};

/// What VirusTotal contributed for this file.
#[derive(Debug, Clone, Copy)]
pub enum VtEvidence<'a> {
    /// No key or `--offline`: an engine status for the whole scan, not a gap.
    NotUsed,
    Lookup(&'a Lookup),
}

#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// `None`: ClamAV was set not to check this file (not a gap).
    pub clamav: Option<&'a FileOutcome>,
    /// `None`: Defender has no answer for this file (the scan stopped on an
    /// error first). The file is then at least inconclusive.
    pub defender: Option<&'a FileOutcome>,
    pub virustotal: VtEvidence<'a>,
    /// From the inventory (name tricks, system DLL name, Steam DLL, protector).
    pub static_signals: &'a [ReasonCategory],
    pub signature: Signature,
    /// When the local engines ran, for their reasons.
    pub scanned_at: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileGap {
    pub reason: GapReason,
    pub engine: GapEngine,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerdict {
    pub verdict: Verdict,
    pub reasons: Vec<Reason>,
    pub observations: Vec<Observation>,
    pub gaps: Vec<FileGap>,
}

/// The label category: first match wins, `generic` when nothing matches.
pub fn categorize(label: &str) -> ReasonCategory {
    let tokens = tokens(label);
    let has = |list: &[&str]| tokens.iter().any(|t| list.contains(&t.as_str()));
    if has(rules::SPECIFIC_MALWARE_TOKENS) {
        ReasonCategory::SpecificMalware
    } else if has(rules::CRACK_TOOL_TOKENS) {
        ReasonCategory::CrackTool
    } else if has(rules::PUA_TOKENS) {
        ReasonCategory::Pua
    } else if has(rules::PACKER_TOKENS) {
        ReasonCategory::Packer
    } else {
        ReasonCategory::Generic
    }
}

fn tokens(label: &str) -> Vec<String> {
    label
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

fn category_name(c: ReasonCategory) -> &'static str {
    match c {
        ReasonCategory::Generic => "generic",
        ReasonCategory::Packer => "packer",
        ReasonCategory::Pua => "pua",
        _ => "",
    }
}

/// Words that say what kind of thing a label is, not which family.
const NOT_FAMILY: &[&str] = &[
    "trojan",
    "gen",
    "generic",
    "heur",
    "heuristic",
    "variant",
    "win32",
    "win64",
    "w32",
    "w64",
    "msil",
    "win",
    "not",
    "virus",
    "of",
    "a",
    "potentially",
    "unsafe",
    "unwanted",
    "application",
    "program",
    "malware",
    "malicious",
    "hacktool",
    "risktool",
    "riskware",
    "pua",
    "pup",
    "application",
    "suspicious",
    "ml",
    "ai",
    "score",
    "agent",
    "unofficial",
    "mtb",
    "dos",
    "file",
];

/// The family token used to group engines: the first word that is not a type,
/// platform or variant suffix. `None` for purely generic labels.
fn family(label: &str) -> Option<String> {
    tokens(label).into_iter().find(|t| {
        t.len() >= 3
            && !NOT_FAMILY.contains(&t.as_str())
            && !t.bytes().all(|b| b.is_ascii_digit())
            && !(t.len() >= 6 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

fn oem_group(engine: &str) -> Option<&'static str> {
    rules::OEM_GROUPS
        .iter()
        .find(|(_, members)| members.contains(&engine))
        .map(|(name, _)| *name)
}

struct VtSummary {
    groups: u32,
    specific_groups: u32,
    crack_majority: bool,
    all_fp_categories: bool,
    dominant: ReasonCategory,
}

/// Groups the engines that flagged the file. Engines in one OEM group, or
/// whose labels share a family, count once.
fn summarize(r: &FileReport) -> VtSummary {
    let mut groups: BTreeMap<String, BTreeSet<ReasonCategory>> = BTreeMap::new();
    let mut labels = 0u32;
    let mut cracks = 0u32;
    let mut all_fp = true;
    for (engine, res) in &r.results {
        if res.category != "malicious" {
            continue;
        }
        let label = res.result.as_deref().unwrap_or("");
        let cat = categorize(label);
        labels += 1;
        cracks += u32::from(cat == ReasonCategory::CrackTool);
        all_fp &= rules::FP_CATEGORIES.contains(&category_name(cat));
        let key = match (oem_group(engine), family(label)) {
            (Some(g), _) => format!("oem:{g}"),
            (None, Some(f)) => format!("family:{f}"),
            (None, None) => format!("engine:{engine}"),
        };
        groups.entry(key).or_default().insert(cat);
    }
    // Per-engine results may be missing ("no information"): the count still flags the file.
    let group_count = u32::try_from(groups.len()).unwrap_or(u32::MAX);
    let specific = u32::try_from(
        groups
            .values()
            .filter(|c| c.contains(&ReasonCategory::SpecificMalware))
            .count(),
    )
    .unwrap_or(0);
    let crack_majority = labels > 0 && cracks * 2 > labels;
    let dominant = if specific > 0 {
        ReasonCategory::SpecificMalware
    } else if crack_majority {
        ReasonCategory::CrackTool
    } else {
        r.threat_label
            .as_deref()
            .map_or(ReasonCategory::Generic, categorize)
    };
    VtSummary {
        groups: group_count,
        specific_groups: specific,
        crack_majority,
        all_fp_categories: all_fp,
        dominant,
    }
}

fn local(
    source: ReasonSource,
    engine: GapEngine,
    outcome: &FileOutcome,
    at: &str,
    out: &mut FileVerdict,
) -> (Verdict, bool) {
    match outcome {
        FileOutcome::Clean => (Verdict::NothingFound, false),
        FileOutcome::Detected { label } => {
            let cat = categorize(label);
            out.reasons.push(Reason {
                source,
                category: cat,
                label: Some(label.clone()),
                detected: None,
                total: None,
                independent_groups: None,
                detail: None,
                analyzed_at: at.to_owned(),
            });
            let v = if cat == ReasonCategory::SpecificMalware {
                Verdict::Dangerous
            } else {
                Verdict::Suspicious
            };
            (v, cat == ReasonCategory::SpecificMalware)
        }
        FileOutcome::Gap { reason, detail } => {
            out.gaps.push(FileGap {
                reason: *reason,
                engine,
                detail: detail.clone(),
            });
            if *reason == GapReason::RemovedDuringScan {
                // The removal is a signal of its own (error policy).
                out.reasons.push(Reason {
                    source,
                    category: ReasonCategory::RemovedByDefender,
                    label: None,
                    detected: None,
                    total: None,
                    independent_groups: None,
                    detail: Some(
                        "the file disappeared during the scan, often Defender real-time protection"
                            .into(),
                    ),
                    analyzed_at: at.to_owned(),
                });
                (Verdict::Suspicious, false)
            } else {
                (Verdict::NothingFound, false)
            }
        }
    }
}

fn static_reason(category: ReasonCategory, detail: &str, at: &str) -> Reason {
    Reason {
        source: ReasonSource::Static,
        category,
        label: None,
        detected: None,
        total: None,
        independent_groups: None,
        detail: Some(detail.to_owned()),
        analyzed_at: at.to_owned(),
    }
}

pub fn evaluate(e: &Evidence<'_>) -> FileVerdict {
    let mut out = FileVerdict {
        verdict: Verdict::NothingFound,
        reasons: Vec::new(),
        observations: Vec::new(),
        gaps: Vec::new(),
    };
    let mut verdicts = Vec::new();

    // Local engines.
    let strong_c = match e.clamav {
        Some(c) => {
            let (v, strong) = local(
                ReasonSource::Clamav,
                GapEngine::Clamav,
                c,
                e.scanned_at,
                &mut out,
            );
            verdicts.push(v);
            strong
        }
        None => false,
    };
    let strong_d = match e.defender {
        Some(d) => {
            let (v, strong) = local(
                ReasonSource::Defender,
                GapEngine::Defender,
                d,
                e.scanned_at,
                &mut out,
            );
            verdicts.push(v);
            strong
        }
        // A required engine with no answer: never "nothing found".
        None => {
            verdicts.push(Verdict::Inconclusive);
            false
        }
    };

    // Static checks.
    let mut strong_static = false;
    let broken_sig = matches!(e.signature, Signature::Invalid | Signature::Altered);
    let steam = e.static_signals.contains(&ReasonCategory::SteamEmulator);
    for s in e.static_signals {
        let (detail, v) = match s {
            ReasonCategory::TypeMismatch => (
                "the real type differs from the extension",
                Verdict::Suspicious,
            ),
            ReasonCategory::DoubleExtension => (
                "double extension or a right-to-left character in the name",
                Verdict::Suspicious,
            ),
            ReasonCategory::HiddenExecutable => (
                "an executable with a non-executable extension",
                Verdict::Suspicious,
            ),
            ReasonCategory::Protector => (
                "protected or obfuscated code that cannot be read",
                Verdict::Suspicious,
            ),
            ReasonCategory::SystemDllOutOfPlace => {
                let unsigned = matches!(
                    e.signature,
                    Signature::Unsigned | Signature::Invalid | Signature::Altered
                );
                (
                    "a Windows system DLL name outside System32",
                    if unsigned {
                        Verdict::Suspicious
                    } else {
                        Verdict::NothingFound
                    },
                )
            }
            ReasonCategory::SteamEmulator => (
                "a Steam DLL not signed by Valve (emulator)",
                Verdict::NothingFound,
            ),
            _ => continue,
        };
        strong_static |= v == Verdict::Suspicious;
        out.reasons.push(static_reason(*s, detail, e.scanned_at));
        verdicts.push(v);
    }
    // A Steam emulator DLL is not signed by Valve by definition: its signature
    // state is already the SteamEmulator reason, never a verdict of its own.
    if broken_sig && !steam {
        out.reasons.push(static_reason(
            ReasonCategory::SignatureBroken,
            "the signature is invalid or the file was changed after signing",
            e.scanned_at,
        ));
        verdicts.push(Verdict::Suspicious);
        strong_static = true;
    }

    // VirusTotal.
    match e.virustotal {
        VtEvidence::NotUsed => {}
        VtEvidence::Lookup(Lookup::Unknown) => out.gaps.push(FileGap {
            reason: GapReason::VtUnknown,
            engine: GapEngine::Virustotal,
            detail: "VirusTotal has never seen this hash".into(),
        }),
        VtEvidence::Lookup(Lookup::QuotaExhausted) => out.gaps.push(FileGap {
            reason: GapReason::VtQuotaExhausted,
            engine: GapEngine::Virustotal,
            detail: "not looked up: VirusTotal quota exhausted".into(),
        }),
        VtEvidence::Lookup(Lookup::Found(r)) => {
            let at = rfc3339(r.analyzed_at);
            if r.stats.engine_gaps() > 0 {
                out.gaps.push(FileGap {
                    reason: GapReason::VtEngineGaps,
                    engine: GapEngine::Virustotal,
                    detail: format!(
                        "{} VirusTotal engines could not analyse the file",
                        r.stats.engine_gaps()
                    ),
                });
            }
            if r.stats.malicious > 0 {
                let s = summarize(r);
                out.reasons.push(Reason {
                    source: ReasonSource::Virustotal,
                    category: s.dominant,
                    label: r.threat_label.clone(),
                    detected: Some(r.stats.malicious),
                    total: Some(r.stats.total()),
                    independent_groups: Some(s.groups),
                    detail: None,
                    analyzed_at: at.clone(),
                });
                let sandbox = !r.sandbox_malicious.is_empty();
                if sandbox {
                    out.reasons.push(Reason {
                        source: ReasonSource::Virustotal,
                        category: ReasonCategory::SandboxMalicious,
                        label: None,
                        detected: Some(
                            u32::try_from(r.sandbox_malicious.len()).unwrap_or(u32::MAX),
                        ),
                        total: Some(u32::try_from(r.sandboxes).unwrap_or(u32::MAX)),
                        independent_groups: None,
                        detail: Some(r.sandbox_malicious.join(", ")),
                        analyzed_at: at.clone(),
                    });
                }
                let dangerous = s.specific_groups >= rules::DANGEROUS_SPECIFIC_GROUPS
                    || (s.groups >= rules::DANGEROUS_BROAD_GROUPS && !s.crack_majority)
                    || (rules::DANGEROUS_SANDBOX && sandbox && s.specific_groups >= 1);
                verdicts.push(if dangerous {
                    Verdict::Dangerous
                } else {
                    Verdict::Suspicious
                });
                if s.crack_majority {
                    out.observations.push(Observation::CrackBehaviour);
                }
                let strong_local = strong_c || strong_d || strong_static;
                if (1..=rules::FP_MAX_GROUPS).contains(&s.groups)
                    && s.all_fp_categories
                    && !sandbox
                    && !strong_local
                {
                    out.observations.push(Observation::ProbableFalsePositive);
                }
            }
        }
    }

    out.verdict = combine(verdicts, out.gaps.iter().any(|g| counts(g.reason)));
    out
}

/// Whether a gap makes a file inconclusive (`rules::INFORMATIVE_GAPS`).
pub fn counts(reason: GapReason) -> bool {
    !rules::INFORMATIVE_GAPS.contains(&reason.code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::virustotal::model::{AnalysisStats, EngineResult, parse_file_report};

    const FIXTURE: &str = include_str!("../../../../tests/fixtures/virustotal/onlinefix64.json");
    const AT: &str = "2026-12-21T12:00:00Z";

    fn vt(malicious: &[(&str, &str)], undetected: u32, gaps: u32) -> Lookup {
        let results = malicious
            .iter()
            .map(|(e, l)| {
                (
                    (*e).to_owned(),
                    EngineResult {
                        category: "malicious".into(),
                        result: Some((*l).to_owned()),
                    },
                )
            })
            .collect();
        let m = u32::try_from(malicious.len()).unwrap();
        Lookup::Found(Box::new(FileReport {
            sha256: "00".into(),
            stats: AnalysisStats {
                malicious: m,
                undetected,
                type_unsupported: gaps,
                ..AnalysisStats::default()
            },
            results,
            analyzed_at: 1_797_812_215,
            threat_label: None,
            threat_categories: vec![],
            sandbox_malicious: vec![],
            sandboxes: 0,
        }))
    }

    fn eval(
        clamav: &FileOutcome,
        vt: VtEvidence<'_>,
        signals: &[ReasonCategory],
        sig: Signature,
    ) -> FileVerdict {
        evaluate(&Evidence {
            clamav: Some(clamav),
            defender: Some(&FileOutcome::Clean),
            virustotal: vt,
            static_signals: signals,
            signature: sig,
            scanned_at: AT,
        })
    }

    fn detected(l: &str) -> FileOutcome {
        FileOutcome::Detected { label: l.into() }
    }

    #[test]
    fn categories() {
        assert_eq!(
            categorize("Trojan:Win32/Lumma.RPX!MTB"),
            ReasonCategory::SpecificMalware
        );
        assert_eq!(
            categorize("PWS:Win32/Zbot"),
            ReasonCategory::SpecificMalware
        );
        assert_eq!(
            categorize("Win.Ransomware.Lockbit-1"),
            ReasonCategory::SpecificMalware
        );
        assert_eq!(
            categorize("HackTool:Win64/Crack!MTB"),
            ReasonCategory::CrackTool
        );
        assert_eq!(categorize("Riskware.Crack"), ReasonCategory::CrackTool);
        assert_eq!(categorize("PUA.Win.Adware.Agent"), ReasonCategory::Pua);
        assert_eq!(categorize("Packed.VMProtect"), ReasonCategory::Packer);
        assert_eq!(categorize("Trojan.Generic.123"), ReasonCategory::Generic);
        // "rat" only as a whole word.
        assert_eq!(categorize("Trojan.Pirate"), ReasonCategory::Generic);
    }

    #[test]
    fn families_group_engines() {
        assert_eq!(family("HackTool:Win64/Crack!MTB").as_deref(), Some("crack"));
        assert_eq!(
            family("not-a-virus:HEUR:RiskTool.Win64.Crack.gen").as_deref(),
            Some("crack")
        );
        assert_eq!(
            family("a variant of Win64/HackTool.Crack.A potentially unsafe").as_deref(),
            Some("crack")
        );
        assert_eq!(family("Trojan.Generic.123456"), None);
        assert_eq!(
            family("Gen:Variant.Crack.Kepavll.12").as_deref(),
            Some("crack")
        );
    }

    #[test]
    fn oem_engines_count_once() {
        let l = vt(
            &[
                ("BitDefender", "Gen:Variant.X.1"),
                ("ALYac", "Gen:Variant.X.1"),
                ("GData", "Trojan.Y"),
            ],
            60,
            0,
        );
        let Lookup::Found(r) = &l else { panic!() };
        assert_eq!(summarize(r).groups, 1);
    }

    #[test]
    fn local_specific_detection_is_dangerous() {
        let v = eval(
            &detected("Win.Trojan.RedLine-1"),
            VtEvidence::NotUsed,
            &[],
            Signature::Unknown,
        );
        assert_eq!(v.verdict, Verdict::Dangerous);
    }

    #[test]
    fn two_specific_groups_are_dangerous() {
        let l = vt(
            &[
                ("Kaspersky", "Trojan-PSW.Win32.Lumma.a"),
                ("ESET-NOD32", "Win32/Spy.Agent.Stealer"),
            ],
            60,
            0,
        );
        assert_eq!(
            eval(
                &FileOutcome::Clean,
                VtEvidence::Lookup(&l),
                &[],
                Signature::Unknown
            )
            .verdict,
            Verdict::Dangerous
        );
    }

    #[test]
    fn broad_agreement_is_dangerous_unless_mostly_crack() {
        let names: Vec<String> = (0..20).map(|i| format!("Engine{i}")).collect();
        let fams: Vec<String> = (0..20).map(|i| format!("Win32.Fam{i}x")).collect();
        let pairs: Vec<(&str, &str)> = names
            .iter()
            .zip(&fams)
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let l = vt(&pairs, 40, 0);
        assert_eq!(
            eval(
                &FileOutcome::Clean,
                VtEvidence::Lookup(&l),
                &[],
                Signature::Unknown
            )
            .verdict,
            Verdict::Dangerous
        );

        let cracks: Vec<String> = (0..20).map(|i| format!("HackTool.Crack{i}x")).collect();
        let pairs: Vec<(&str, &str)> = names
            .iter()
            .zip(&cracks)
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let l = vt(&pairs, 40, 0);
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&l),
            &[],
            Signature::Unknown,
        );
        assert_eq!(v.verdict, Verdict::Suspicious);
        assert!(v.observations.contains(&Observation::CrackBehaviour));
    }

    #[test]
    fn sandbox_plus_one_specific_group_is_dangerous() {
        let mut l = vt(&[("Kaspersky", "Trojan-Spy.Win32.Stealer.a")], 60, 0);
        if let Lookup::Found(r) = &mut l {
            r.sandbox_malicious = vec!["Zenbox".into()];
            r.sandboxes = 1;
        }
        assert_eq!(
            eval(
                &FileOutcome::Clean,
                VtEvidence::Lookup(&l),
                &[],
                Signature::Unknown
            )
            .verdict,
            Verdict::Dangerous
        );
    }

    /// A file ClamAV was set to skip rests on Defender: no gap of its own,
    /// and a Defender gap still makes it inconclusive.
    #[test]
    fn file_left_out_of_clamav_rests_on_defender() {
        let base = |defender: &FileOutcome| {
            evaluate(&Evidence {
                clamav: None,
                defender: Some(defender),
                virustotal: VtEvidence::NotUsed,
                static_signals: &[],
                signature: Signature::Unknown,
                scanned_at: AT,
            })
        };
        let v = base(&FileOutcome::Clean);
        assert_eq!(v.verdict, Verdict::NothingFound);
        assert!(v.gaps.is_empty());
        let v = base(&detected("Trojan:Win32/Lumma.RPX!MTB"));
        assert_eq!(v.verdict, Verdict::Dangerous);
        let v = base(&FileOutcome::Gap {
            reason: GapReason::PasswordProtected,
            detail: "x".into(),
        });
        assert_eq!(v.verdict, Verdict::Inconclusive);
        assert_eq!(v.gaps[0].engine, GapEngine::Defender);
        // No Defender answer at all (the scan stopped): inconclusive, but a
        // detection elsewhere still shows.
        let none = |clamav: &FileOutcome| {
            evaluate(&Evidence {
                clamav: Some(clamav),
                defender: None,
                virustotal: VtEvidence::NotUsed,
                static_signals: &[],
                signature: Signature::Unknown,
                scanned_at: AT,
            })
            .verdict
        };
        assert_eq!(none(&FileOutcome::Clean), Verdict::Inconclusive);
        assert_eq!(
            none(&detected("Win.Ransomware.Lockbit-1")),
            Verdict::Dangerous
        );
    }

    #[test]
    fn gaps_make_it_inconclusive_never_nothing_found() {
        let gap = FileOutcome::Gap {
            reason: GapReason::PasswordProtected,
            detail: "x".into(),
        };
        let v = eval(&gap, VtEvidence::NotUsed, &[], Signature::Unknown);
        assert_eq!(v.verdict, Verdict::Inconclusive);
        assert_eq!(v.gaps[0].engine, GapEngine::Clamav);

        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&Lookup::Unknown),
            &[],
            Signature::Unknown,
        );
        assert_eq!(v.verdict, Verdict::Inconclusive);
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&Lookup::QuotaExhausted),
            &[],
            Signature::Unknown,
        );
        assert_eq!(v.verdict, Verdict::Inconclusive);
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&vt(&[], 60, 3)),
            &[],
            Signature::Unknown,
        );
        assert_eq!(v.gaps[0].reason, GapReason::VtEngineGaps);
        // Listed, but informative only (rules 0.3.0).
        assert_eq!(v.verdict, Verdict::NothingFound);
    }

    #[test]
    fn removed_during_scan_is_suspicious_and_a_gap() {
        let gone = FileOutcome::Gap {
            reason: GapReason::RemovedDuringScan,
            detail: "x".into(),
        };
        let v = eval(&gone, VtEvidence::NotUsed, &[], Signature::Unknown);
        assert_eq!(v.verdict, Verdict::Suspicious);
        assert_eq!(v.gaps.len(), 1);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.category == ReasonCategory::RemovedByDefender)
        );
    }

    #[test]
    fn unsigned_alone_never_raises() {
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::NotUsed,
            &[],
            Signature::Unsigned,
        );
        assert_eq!(v.verdict, Verdict::NothingFound);
    }

    #[test]
    fn name_tricks_are_suspicious() {
        for s in [
            ReasonCategory::DoubleExtension,
            ReasonCategory::HiddenExecutable,
            ReasonCategory::TypeMismatch,
            ReasonCategory::Protector,
        ] {
            assert_eq!(
                eval(
                    &FileOutcome::Clean,
                    VtEvidence::NotUsed,
                    &[s],
                    Signature::Unknown
                )
                .verdict,
                Verdict::Suspicious,
                "{s:?}"
            );
        }
    }

    #[test]
    fn system_dll_name_needs_a_bad_signature() {
        let s = [ReasonCategory::SystemDllOutOfPlace];
        assert_eq!(
            eval(
                &FileOutcome::Clean,
                VtEvidence::NotUsed,
                &s,
                Signature::Valid
            )
            .verdict,
            Verdict::NothingFound
        );
        assert_eq!(
            eval(
                &FileOutcome::Clean,
                VtEvidence::NotUsed,
                &s,
                Signature::Unsigned
            )
            .verdict,
            Verdict::Suspicious
        );
    }

    // Calibration cases of 2026-12-21 (docs/verdict-rules.md).

    fn onlinefix() -> Lookup {
        Lookup::Found(Box::new(
            parse_file_report(
                FIXTURE,
                "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f",
            )
            .unwrap(),
        ))
    }

    #[test]
    fn calibration_cases() {
        let mut folder = Vec::new();

        // OnlineFix64.dll: 39/66, crack, VMProtect.
        let l = onlinefix();
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&l),
            &[ReasonCategory::Protector],
            Signature::Unsigned,
        );
        assert_eq!(v.verdict, Verdict::Suspicious, "OnlineFix64.dll");
        assert!(v.observations.contains(&Observation::CrackBehaviour));
        let r = v
            .reasons
            .iter()
            .find(|r| r.source == ReasonSource::Virustotal && r.detected.is_some())
            .unwrap();
        assert_eq!((r.detected, r.total), (Some(39), Some(66)));
        assert!(!v.observations.contains(&Observation::ProbableFalsePositive));
        folder.push(v);

        // winmm.dll: 22/69, system DLL name out of place.
        let mut m: Vec<(String, String)> = rules::OEM_GROUPS[0]
            .1
            .iter()
            .map(|e| ((*e).to_owned(), "Gen:Variant.Crack.Winmm.3".to_owned()))
            .collect();
        let others = [
            "Trojan:Win64/Wacatac.B!ml",
            "HackTool.Crack",
            "Riskware.Crack",
            "Generic.ml",
            "Win64.Crack.gen",
            "Trojan.Wacatac",
        ];
        for i in 0..11 {
            m.push((format!("Other{i}"), others[i % others.len()].to_owned()));
        }
        assert_eq!(m.len(), 22);
        let pairs: Vec<(&str, &str)> = m.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let l = vt(&pairs, 47, 0);
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&l),
            &[ReasonCategory::SystemDllOutOfPlace],
            Signature::Unsigned,
        );
        assert_eq!(v.verdict, Verdict::Suspicious, "winmm.dll");
        assert!(
            v.reasons
                .iter()
                .any(|r| r.category == ReasonCategory::SystemDllOutOfPlace)
        );
        folder.push(v);

        // StubDRM64.dll: 6/68, mostly gamehack/PUA.
        let l = vt(
            &[
                ("A", "GameHack.Stub"),
                ("B", "PUA.GameHack"),
                ("C", "Riskware.GameHack"),
                ("D", "PUP.Optional.Stub"),
                ("E", "GameHack.Win64"),
                ("F", "Generic.Malware"),
            ],
            62,
            0,
        );
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&l),
            &[],
            Signature::Unsigned,
        );
        assert_eq!(v.verdict, Verdict::Suspicious, "StubDRM64.dll");
        folder.push(v);

        // steam_api64.dll emulator: 0/69, not signed by Valve.
        let l = vt(&[], 69, 0);
        let v = eval(
            &FileOutcome::Clean,
            VtEvidence::Lookup(&l),
            &[ReasonCategory::SteamEmulator],
            Signature::Invalid,
        );
        assert_eq!(v.verdict, Verdict::NothingFound, "steam_api64.dll");
        assert!(
            v.reasons
                .iter()
                .any(|r| r.category == ReasonCategory::SteamEmulator)
        );
        folder.push(v);

        // VisualCppRedist_AIO: 1/67 + ClamAV PUA.Win.Packer.
        let l = vt(&[("Bkav", "W32.AIDetectMalware")], 66, 0);
        let v = eval(
            &detected("PUA.Win.Packer.Upx-1"),
            VtEvidence::Lookup(&l),
            &[],
            Signature::Valid,
        );
        assert_eq!(v.verdict, Verdict::Suspicious, "VisualCppRedist_AIO");
        assert!(v.observations.contains(&Observation::ProbableFalsePositive));
        folder.push(v);

        // SparkingZERO-Win64-Shipping.exe: 0/68 + ClamAV PUA.Win.Adware.
        let l = vt(&[], 68, 0);
        let v = eval(
            &detected("PUA.Win.Adware.Agent-1"),
            VtEvidence::Lookup(&l),
            &[],
            Signature::Valid,
        );
        assert_eq!(v.verdict, Verdict::Suspicious, "SparkingZERO");
        assert!(v.observations.is_empty());
        folder.push(v);

        // UEPrereqSetup_x64.exe: 0/63 + ClamAV over the limit.
        let l = vt(&[], 63, 0);
        let big = FileOutcome::Gap {
            reason: GapReason::TooLarge,
            detail: "Heuristics.Limits.Exceeded.MaxFileSize".into(),
        };
        let v = eval(&big, VtEvidence::Lookup(&l), &[], Signature::Valid);
        assert_eq!(v.verdict, Verdict::Inconclusive, "UEPrereqSetup_x64.exe");
        folder.push(v);

        let has_gaps = folder.iter().any(|f| !f.gaps.is_empty());
        assert_eq!(
            combine(folder.iter().map(|f| f.verdict), has_gaps),
            Verdict::Suspicious,
            "folder"
        );
    }
}
