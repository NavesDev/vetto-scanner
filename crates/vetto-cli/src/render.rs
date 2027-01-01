//! Human-readable output. Renders the core's report; decides nothing.

use vetto_core::report::{
    Check, Checks, ClamavScope, EngineStatus, Finding, Observation, Reason, ReasonCategory,
    ReasonSource, ScanReport, ScanStatus,
};
use vetto_core::verdict::Verdict;

/// File names are untrusted: control and bidi characters are shown escaped so
/// they cannot move the cursor, hide text or reorder a line.
pub fn esc(s: &str) -> String {
    s.chars()
        .map(|c| {
            let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || bidi { format!("\\u{{{:04x}}}", c as u32) } else { c.to_string() }
        })
        .collect()
}

fn verdict_text(v: Verdict) -> &'static str {
    match v {
        Verdict::NothingFound => "Nothing found",
        Verdict::Suspicious => "Suspicious",
        Verdict::Dangerous => "Dangerous",
        Verdict::Inconclusive => "Inconclusive",
    }
}

fn verdict_note(v: Verdict) -> &'static str {
    match v {
        Verdict::NothingFound => {
            "No engine reported anything. This is not a guarantee that the files are harmless."
        }
        Verdict::Suspicious => {
            "Alerts without evidence of specific malware, or code that cannot be read."
        }
        Verdict::Dangerous => {
            "Specific malware detected, or broad agreement between independent engines."
        }
        Verdict::Inconclusive => "Some files could not be fully checked. See the gaps below.",
    }
}

fn source(s: ReasonSource) -> &'static str {
    match s {
        ReasonSource::Clamav => "ClamAV",
        ReasonSource::Defender => "Defender",
        ReasonSource::Virustotal => "VirusTotal",
        ReasonSource::Static => "Static",
    }
}

fn category(c: ReasonCategory) -> &'static str {
    match c {
        ReasonCategory::SpecificMalware => "specific malware",
        ReasonCategory::CrackTool => "crack tool",
        ReasonCategory::Pua => "potentially unwanted",
        ReasonCategory::Packer => "packer",
        ReasonCategory::Generic => "generic detection",
        ReasonCategory::TypeMismatch => "type differs from extension",
        ReasonCategory::DoubleExtension => "double extension",
        ReasonCategory::HiddenExecutable => "hidden executable",
        ReasonCategory::Protector => "protected code",
        ReasonCategory::SignatureBroken => "broken signature",
        ReasonCategory::SystemDllOutOfPlace => "system DLL name out of place",
        ReasonCategory::SteamEmulator => "Steam emulator DLL",
        ReasonCategory::Unsigned => "unsigned",
        ReasonCategory::SignedKnownPublisher => "signed by a known publisher",
        ReasonCategory::SandboxMalicious => "sandbox verdict malicious",
        ReasonCategory::RemovedByDefender => "removed during the scan",
    }
}

fn reason_line(r: &Reason) -> String {
    let mut s = format!("{}: {}", source(r.source), category(r.category));
    if let (Some(d), Some(t)) = (r.detected, r.total) {
        s.push_str(&format!(", {d} of {t}"));
    }
    if let Some(g) = r.independent_groups {
        s.push_str(&format!(" ({g} independent groups)"));
    }
    if let Some(l) = &r.label {
        s.push_str(&format!(", label {}", esc(l)));
    }
    if let Some(d) = &r.detail {
        s.push_str(&format!(" — {}", esc(d)));
    }
    if r.source == ReasonSource::Virustotal {
        s.push_str(&format!(" [analysed {}]", r.analyzed_at));
    }
    s
}

fn observation(o: Observation) -> &'static str {
    match o {
        Observation::ProbableFalsePositive => {
            "probable false positive (the alert stays: verdict unchanged)"
        }
        Observation::CrackBehaviour => "behaves like a crack; malware cannot be ruled out",
        Observation::OldAnalysis => "VirusTotal analysis is old",
    }
}

fn status(s: EngineStatus) -> &'static str {
    match s {
        EngineStatus::Completed => "completed",
        EngineStatus::Partial => "partial",
        EngineStatus::NotConfigured => "not configured",
        EngineStatus::Offline => "offline",
        EngineStatus::QuotaExhausted => "quota exhausted",
        EngineStatus::Failed => "failed",
        EngineStatus::Cancelled => "cancelled",
        EngineStatus::Off => "off",
    }
}

fn finding(f: &Finding, out: &mut String) {
    out.push_str(&format!(
        "  [{}] {}\n",
        verdict_text(f.verdict).to_lowercase(),
        esc(&f.path)
    ));
    for p in &f.other_paths {
        out.push_str(&format!("      same file: {}\n", esc(p)));
    }
    for r in &f.reasons {
        out.push_str(&format!("      - {}\n", reason_line(r)));
    }
    for o in &f.observations {
        out.push_str(&format!("      · {}\n", observation(*o)));
    }
    if let Some(c) = &f.checks {
        out.push_str(&format!("      engines: {}\n", checks_line(c)));
    }
}

fn check_text(c: Check) -> &'static str {
    match c {
        Check::Clean => "nothing found",
        Check::Detected => "detected",
        Check::Gap => "not fully checked",
        Check::Unknown => "never seen",
        Check::NotChecked => "not checked",
    }
}

/// `ClamAV nothing found · Defender detected · VirusTotal 3 of 70`.
fn checks_line(c: &Checks) -> String {
    let vt = match (c.virustotal, c.vt_detected, c.vt_total) {
        (Check::Clean | Check::Detected, Some(d), Some(t)) => format!("{d} of {t}"),
        (other, _, _) => check_text(other).to_owned(),
    };
    format!(
        "ClamAV {} · Defender {} · VirusTotal {vt}",
        check_text(c.clamav),
        check_text(c.defender)
    )
}

/// `vetto engines status`.
pub fn engines(s: &vetto_core::setup::EnginesStatus) -> String {
    let mut out = String::new();
    match &s.clamav.version {
        Some(v) => out.push_str(&format!("ClamAV: {v} ({})\n", esc(&s.clamav.clamscan))),
        None => out.push_str(&format!(
            "ClamAV: not found or not working at {}\n",
            esc(&s.clamav.clamscan)
        )),
    }
    match (s.clamav.daily_version, &s.clamav.database_built_at) {
        (Some(v), Some(at)) => out.push_str(&format!("  database: daily {v}, built {at}\n")),
        _ => out.push_str(&format!(
            "  database: missing in {}. Run `vetto engines update`.\n",
            esc(&s.clamav.database)
        )),
    }
    if s.defender.found {
        out.push_str("Defender: available\n");
    } else {
        out.push_str(&format!(
            "Defender: MpCmdRun.exe not found at {}\n",
            esc(&s.defender.mpcmdrun)
        ));
    }
    out.push_str(match s.virustotal.key_source {
        Some(vetto_core::setup::KeySource::Environment) => "VirusTotal: key from VT_API_KEY\n",
        Some(vetto_core::setup::KeySource::CredentialManager) => {
            "VirusTotal: key in Windows Credential Manager\n"
        }
        None => "VirusTotal: not configured (run `vetto config set-key`)\n",
    });
    out
}

/// One line of `vetto report list`.
pub fn list_line(r: &ScanReport) -> String {
    let outcome = match (r.status, r.verdict) {
        (ScanStatus::Completed, Some(v)) => verdict_text(v).to_lowercase(),
        (ScanStatus::Error, _) => "error".to_owned(),
        (ScanStatus::Cancelled, _) => "cancelled".to_owned(),
        (ScanStatus::Completed, None) => "incomplete".to_owned(),
    };
    let input = r.input.first().map(|s| esc(s)).unwrap_or_default();
    let more = if r.input.len() > 1 {
        format!(" (+{})", r.input.len() - 1)
    } else {
        String::new()
    };
    format!(
        "{}  {}  {:<13}  {:>6} files  {input}{more}",
        r.started_at, r.id, outcome, r.summary.files
    )
}

pub fn human(r: &ScanReport) -> String {
    let mut out = String::new();
    match (r.status, r.verdict, &r.error) {
        (ScanStatus::Completed, Some(v), _) => {
            out.push_str(&format!(
                "Verdict: {}\n  {}\n\n",
                verdict_text(v),
                verdict_note(v)
            ));
        }
        (ScanStatus::Error, _, Some(e)) => {
            out.push_str(&format!(
                "Error: {} ({:?}). The scan stopped; there is no verdict.\n",
                esc(&e.message),
                e.code
            ));
            if let Some(p) = &e.path {
                out.push_str(&format!("  File: {}\n", esc(p)));
            }
            out.push('\n');
        }
        (ScanStatus::Cancelled, _, _) => out.push_str(
            "Cancelled. There is no verdict. `vetto scan --resume` goes on from here.\n\n",
        ),
        _ => out.push_str("Error: incomplete report.\n\n"),
    }
    if let Some(rf) = &r.resumed_from {
        out.push_str(&format!(
            "Resumed from the scan started {}: {} answer(s) reused for files that had not changed.\n\n",
            esc(&rf.started_at),
            rf.reused_results
        ));
    }
    // After an error every file is at least inconclusive: list only the ones
    // an engine had something to say about.
    let flagged: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| match r.status {
            ScanStatus::Error => f.verdict > Verdict::Inconclusive || !f.reasons.is_empty(),
            _ => f.verdict != Verdict::NothingFound,
        })
        .collect();
    if r.status == ScanStatus::Error && !r.findings.is_empty() {
        out.push_str(&format!(
            "Before it stopped, the engines had checked {} file(s).\n",
            r.findings.len()
        ));
    }
    if !flagged.is_empty() {
        out.push_str(&format!("Findings ({}):\n", flagged.len()));
        for f in flagged {
            finding(f, &mut out);
        }
        out.push('\n');
    }
    if !r.gaps.is_empty() {
        out.push_str(&format!("Not fully checked ({}):\n", r.gaps.len()));
        for g in &r.gaps {
            let engine = g
                .engine
                .map(|e| format!(" by {e:?}").to_lowercase())
                .unwrap_or_default();
            let detail = g
                .detail
                .as_deref()
                .map(|d| format!(": {}", esc(d)))
                .unwrap_or_default();
            out.push_str(
                &format!(
                    "  [{}] {} — {}{engine}{detail}\n",
                    format!("{:?}", g.severity).to_lowercase(),
                    esc(&g.path),
                    g.reason.code()
                )
                .to_string(),
            );
        }
        out.push('\n');
    }
    let vt = &r.engines.virustotal;
    out.push_str(&format!(
        "Files: {} ({} unique). Engines: ClamAV {}{}, Defender {}, VirusTotal {}",
        r.summary.files,
        r.summary.unique_files,
        status(r.engines.clamav.status),
        if r.engines.clamav.scope == Some(ClamavScope::Executables) {
            " (executables, scripts and archives only)"
        } else {
            ""
        },
        status(r.engines.defender.status),
        status(vt.status)
    ));
    if let Some(q) = &vt.quota {
        out.push_str(&format!(
            " (daily quota {}/{})",
            q.daily_used, q.daily_allowed
        ));
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_and_bidi() {
        assert_eq!(esc("a\u{1b}[2Jb"), "a\\u{001b}[2Jb");
        assert_eq!(esc("invoice\u{202e}fdp.exe"), "invoice\\u{202e}fdp.exe");
        assert_eq!(esc("ação ü.txt"), "ação ü.txt");
    }

    #[test]
    fn checks_line_names_every_engine() {
        let c = Checks {
            clamav: Check::NotChecked,
            defender: Check::Clean,
            virustotal: Check::Detected,
            vt_detected: Some(3),
            vt_total: Some(70),
        };
        assert_eq!(
            checks_line(&c),
            "ClamAV not checked · Defender nothing found · VirusTotal 3 of 70"
        );
        for c in [
            Check::Clean,
            Check::Detected,
            Check::Gap,
            Check::Unknown,
            Check::NotChecked,
        ] {
            assert!(!check_text(c).contains("safe") && !check_text(c).contains("clean"));
        }
    }

    #[test]
    fn never_says_safe() {
        for v in [
            Verdict::NothingFound,
            Verdict::Suspicious,
            Verdict::Dangerous,
            Verdict::Inconclusive,
        ] {
            let text = format!("{} {}", verdict_text(v), verdict_note(v)).to_lowercase();
            assert!(!text.contains("safe") || text.contains("unsafe"), "{text}");
            assert!(!text.contains(" clean"), "{text}");
        }
    }
}
