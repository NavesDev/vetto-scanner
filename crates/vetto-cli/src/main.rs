//! `vetto` CLI (D1): parses arguments and renders the core's report. No rules here.
//!
//! `scan`, `report`, `engines` and `config` work. `update` is defined so the
//! interface can be reviewed; until it lands it fails loudly with exit 2, never
//! with a verdict.

mod render;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use clap::{Parser, Subcommand, ValueEnum};
use vetto_core::clock::{Clock, SystemClock};
use vetto_core::engines::freshclam;
use vetto_core::engines::virustotal::client::ApiKey;
use vetto_core::error::{EngineId, Interrupt};
use vetto_core::locations::reports as reports_dir;
use vetto_core::platform::credentials;
use vetto_core::report::{ClamavScope, Mode};
use vetto_core::resume;
use vetto_core::scan::{self, Performance, Services, Stage};
use vetto_core::setup::{self, vt_key};
use vetto_core::store;
use vetto_core::update;
use vetto_core::verdict::exit_code;

#[derive(Parser, Debug)]
#[command(
    name = "vetto",
    version = update::VERSION,
    about = "Checks files and explains why they were flagged. Never says \"safe\"."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Scan files or a folder. Exit: 0 nothing found, 10 suspicious, 20 dangerous, 30 inconclusive, 2 error.
    Scan {
        #[arg(required_unless_present = "resume")]
        paths: Vec<PathBuf>,
        /// Go on with the last scan that did not finish (power cut, crash,
        /// Ctrl+C), with its settings. Every file is read again; answers are
        /// reused only for files that have not changed.
        #[arg(long, conflicts_with_all = ["paths", "mode", "offline", "performance", "clamav"])]
        resume: bool,
        #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
        mode: ModeArg,
        /// Print only the JSON report on stdout; progress goes to stderr.
        #[arg(long)]
        json: bool,
        /// Skip VirusTotal; local engines only.
        #[arg(long)]
        offline: bool,
        /// How much of the computer to use: light (1 ClamAV process, the
        /// slowest), balanced (up to 3) or fast (up to 6, ~1 GB of RAM each).
        #[arg(long, value_enum, default_value_t = PerformanceArg::Balanced)]
        performance: PerformanceArg,
        /// Which files ClamAV checks: all, executables (executables, scripts and
        /// archives; much faster on big game folders) or off. Defender always
        /// checks every file.
        #[arg(long, value_enum, default_value_t = ClamavArg::All)]
        clamav: ClamavArg,
    },
    /// Read saved reports.
    Report {
        #[command(subcommand)]
        action: ReportAction,
    },
    /// Engine status and ClamAV database update.
    Engines {
        #[command(subcommand)]
        action: EnginesAction,
    },
    /// Check for and install updates (manual only).
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum PerformanceArg {
    Light,
    Balanced,
    Fast,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ClamavArg {
    All,
    Executables,
    Off,
}

impl From<ClamavArg> for ClamavScope {
    fn from(c: ClamavArg) -> Self {
        match c {
            ClamavArg::All => Self::All,
            ClamavArg::Executables => Self::Executables,
            ClamavArg::Off => Self::Off,
        }
    }
}

impl From<PerformanceArg> for Performance {
    fn from(p: PerformanceArg) -> Self {
        match p {
            PerformanceArg::Light => Self::Light,
            PerformanceArg::Balanced => Self::Balanced,
            PerformanceArg::Fast => Self::Fast,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ModeArg {
    Auto,
    Simple,
    Composite,
}

#[derive(Subcommand, Debug)]
enum ReportAction {
    List {
        #[arg(long)]
        json: bool,
    },
    /// A saved report's id, or the path of a report file (`.json`).
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    Latest {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum EnginesAction {
    Status {
        #[arg(long)]
        json: bool,
    },
    Update,
}

#[derive(Subcommand, Debug)]
enum UpdateAction {
    Check,
    Install {
        /// Do not ask for confirmation (for scripts).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Store the VirusTotal key in Windows Credential Manager. Reads it without echo.
    SetKey,
    ClearKey,
}

static STOP: AtomicBool = AtomicBool::new(false);

/// `engines status` exits 0 when ClamAV (with a database) and Defender are
/// ready, 2 otherwise. `engines update` runs FreshClam.
fn engines_cmd(action: EnginesAction) -> ExitCode {
    match action {
        EnginesAction::Status { json } => {
            let status = match setup::engines_status(&STOP) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("vetto: {}", render::esc(&e.message));
                    return ExitCode::from(exit_code::ERROR);
                }
            };
            let ready = status.ready();
            if json {
                if !print_json(&status) {
                    return ExitCode::from(exit_code::ERROR);
                }
            } else {
                print!("{}", render::engines(&status));
            }
            if ready {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(exit_code::ERROR)
            }
        }
        EnginesAction::Update => {
            if ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).is_err() {
                eprintln!("vetto: Ctrl+C will end the process");
            }
            let cfg = setup::freshclam_config();
            eprintln!("Updating the ClamAV database (about 110 MB the first time)…");
            match freshclam::update(&cfg, &STOP) {
                Ok(lines) => {
                    for l in lines {
                        println!("{}", render::esc(&l));
                    }
                    ExitCode::SUCCESS
                }
                Err(vetto_core::error::Interrupt::Cancelled) => {
                    eprintln!("Cancelled.");
                    ExitCode::from(130)
                }
                Err(vetto_core::error::Interrupt::Failed(e)) => {
                    eprintln!("vetto: {}", render::esc(&e.message));
                    ExitCode::from(exit_code::ERROR)
                }
            }
        }
    }
}

fn print_json(value: &impl serde::Serialize) -> bool {
    match serde_json::to_string_pretty(value) {
        Ok(s) => writeln!(std::io::stdout().lock(), "{s}").is_ok(),
        Err(e) => {
            eprintln!("vetto: cannot serialize: {e}");
            false
        }
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ListItem<'a> {
    id: &'a str,
    started_at: &'a str,
    status: vetto_core::report::ScanStatus,
    verdict: Option<vetto_core::verdict::Verdict>,
    files: u64,
    input: &'a [String],
    path: String,
}

/// `report show` and `report latest` exit with the saved report's code, so a
/// script can read the last verdict without scanning again.
fn report_cmd(action: ReportAction) -> ExitCode {
    let dir = reports_dir();
    let fail = |e: vetto_core::error::SystemError| {
        eprintln!("vetto: {}", render::esc(&e.message));
        ExitCode::from(exit_code::ERROR)
    };
    let (found, json) = match action {
        ReportAction::List { json } => {
            let l = match store::list(&dir) {
                Ok(l) => l,
                Err(e) => return fail(e),
            };
            for u in &l.unreadable {
                eprintln!(
                    "vetto: unreadable report {}: {}",
                    render::esc(&u.path.to_string_lossy()),
                    render::esc(&u.why)
                );
            }
            if json {
                let items: Vec<ListItem<'_>> = l
                    .reports
                    .iter()
                    .map(|s| ListItem {
                        id: &s.report.id,
                        started_at: &s.report.started_at,
                        status: s.report.status,
                        verdict: s.report.verdict,
                        files: s.report.summary.files,
                        input: &s.report.input,
                        path: s.path.to_string_lossy().into_owned(),
                    })
                    .collect();
                return if print_json(&items) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(exit_code::ERROR)
                };
            }
            if l.reports.is_empty() {
                println!("No reports yet.");
            }
            for s in &l.reports {
                println!("{}", render::list_line(&s.report));
            }
            return ExitCode::SUCCESS;
        }
        // A path to a report file (another computer's, say) or a saved report's id.
        ReportAction::Show { id, json } if id.to_lowercase().ends_with(".json") => {
            let path = PathBuf::from(&id);
            let found = store::open(&path).map(|report| {
                Some(store::Saved {
                    path,
                    report,
                    written: None,
                })
            });
            (found, json)
        }
        ReportAction::Show { id, json } => (store::find(&dir, &id), json),
        ReportAction::Latest { json } => (store::latest(&dir), json),
    };
    let saved = match found {
        Ok(Some(s)) => s,
        Ok(None) => {
            eprintln!(
                "vetto: no such report in {}",
                render::esc(&dir.to_string_lossy())
            );
            return ExitCode::from(exit_code::ERROR);
        }
        Err(e) => return fail(e),
    };
    if json {
        if !print_json(&saved.report) {
            return ExitCode::from(exit_code::ERROR);
        }
    } else {
        print!("{}", render::human(&saved.report));
        println!(
            "Report: {} ({})",
            saved.report.id,
            render::esc(&saved.path.to_string_lossy())
        );
    }
    ExitCode::from(saved.report.exit_code())
}

fn scan_cmd(
    paths: &[PathBuf],
    resume: bool,
    mode: ModeArg,
    json: bool,
    offline: bool,
    performance: PerformanceArg,
    clamav: ClamavArg,
) -> ExitCode {
    let now = SystemClock.unix_now();
    // D13: the unfinished scan, to go on with (--resume) or to say it is replaced.
    let pending = setup::pending_scan(now);
    let from = if resume {
        match pending {
            Ok(Some(s)) => {
                eprintln!(
                    "Resuming the scan of {} started {}: {} file(s) already checked by Defender. Every file is read again; answers are reused only for files that have not changed.",
                    s.settings
                        .inputs
                        .iter()
                        .map(|p| render::esc(&p.to_string_lossy()))
                        .collect::<Vec<_>>()
                        .join(", "),
                    s.started_at,
                    s.done()
                );
                Some(s)
            }
            Ok(None) => {
                eprintln!("vetto: no unfinished scan to resume (the last one is kept for 3 days)");
                return ExitCode::from(exit_code::ERROR);
            }
            Err(e) => {
                eprintln!(
                    "vetto: cannot resume: {}. A new scan replaces it.",
                    render::esc(&e.message)
                );
                return ExitCode::from(exit_code::ERROR);
            }
        }
    } else {
        if let Ok(Some(s)) = &pending {
            eprintln!(
                "Note: this replaces the unfinished scan started {} (`vetto scan --resume` goes on with it).",
                s.started_at
            );
        }
        None
    };
    let mut inputs = Vec::new();
    for p in paths {
        match std::path::absolute(p) {
            Ok(a) => inputs.push(a),
            Err(e) => {
                eprintln!(
                    "vetto: cannot resolve {}: {}",
                    render::esc(&p.to_string_lossy()),
                    e.kind()
                );
                return ExitCode::from(exit_code::ERROR);
            }
        }
    }
    let reports = reports_dir();
    let settings = resume::Settings {
        inputs,
        mode: match mode {
            ModeArg::Auto => None,
            ModeArg::Simple => Some(Mode::Simple),
            ModeArg::Composite => Some(Mode::Composite),
        },
        offline,
        performance: performance.into(),
        clamav_scope: clamav.into(),
    };
    let cfg = setup::resumable_config(settings, from);
    let Some(r) = &cfg.resume else {
        return ExitCode::from(exit_code::ERROR);
    };
    let inputs = r.settings.inputs.clone();
    let offline = r.settings.offline;

    let key = if offline {
        None
    } else {
        match vt_key() {
            Ok(k) => k.map(|(k, _)| k),
            Err(e) => {
                eprintln!("vetto: {}", render::esc(&e.message));
                return ExitCode::from(exit_code::ERROR);
            }
        }
    };
    let client = key.map(setup::vt_client);
    // Last tenth printed per engine (ClamAV, Defender), so progress stays short.
    let tenths = [AtomicUsize::new(usize::MAX), AtomicUsize::new(usize::MAX)];
    let progress = |s: Stage| {
        if let Stage::Progress {
            engine,
            done,
            total,
        } = &s
        {
            let slot = &tenths[usize::from(*engine != EngineId::Clamav)];
            let tenth = if *total == 0 { 10 } else { done * 10 / total };
            if slot.swap(tenth, Ordering::Relaxed) == tenth {
                return;
            }
        }
        let msg = match s {
            Stage::Inventory => "Listing files…".to_owned(),
            Stage::Signatures { files } => format!("Signatures: checking {files} file(s)…"),
            Stage::Clamav { files } => format!("ClamAV: checking {files} file(s)…"),
            Stage::Defender { files } => format!("Defender: checking {files} file(s)…"),
            Stage::VirusTotal { hashes } => {
                format!("VirusTotal: looking up {hashes} hash(es), 4 per minute…")
            }
            Stage::Progress {
                engine,
                done,
                total,
            } => {
                let name = if engine == EngineId::Clamav {
                    "ClamAV"
                } else {
                    "Defender"
                };
                format!("{name}: {done} of {total} file(s) done")
            }
            Stage::Verdict => "Deciding verdicts…".to_owned(),
            Stage::Warning { message } => format!("warning: {}", render::esc(&message)),
        };
        eprintln!("{msg}");
    };
    if ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).is_err() {
        eprintln!("vetto: Ctrl+C will end the process without a report");
    }
    let svc = Services {
        virustotal: client.as_ref().map(|c| c as _),
        clock: &SystemClock,
        progress: &progress,
    };
    let report = scan::run(&inputs, &cfg, &svc, &STOP);

    let saved = scan::write_report(&report, &reports);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => {
                let mut out = std::io::stdout().lock();
                if writeln!(out, "{s}").is_err() {
                    return ExitCode::from(exit_code::ERROR);
                }
            }
            Err(e) => {
                eprintln!("vetto: cannot serialize the report: {e}");
                return ExitCode::from(exit_code::ERROR);
            }
        }
    } else {
        print!("{}", render::human(&report));
        println!("Report id: {}", report.id);
    }
    match saved {
        Ok(p) => {
            eprintln!("Report: {}", render::esc(&p.to_string_lossy()));
            if let Some(stem) = p.file_stem() {
                let log = cfg
                    .log_dir
                    .as_ref()
                    .map(|d| d.join(stem).with_extension("log"));
                if let Some(log) = log.filter(|l| l.is_file()) {
                    eprintln!("Log: {}", render::esc(&log.to_string_lossy()));
                }
            }
        }
        Err(e) => {
            // D9: the report must exist; without it the scan is an error.
            eprintln!("vetto: {}", render::esc(&e.message));
            return ExitCode::from(exit_code::ERROR);
        }
    }
    ExitCode::from(report.exit_code())
}

fn config_cmd(action: ConfigAction) -> ExitCode {
    use std::io::IsTerminal;
    let result = match action {
        ConfigAction::SetKey => {
            if !std::io::stdin().is_terminal() {
                eprintln!(
                    "vetto: set-key needs a terminal; it never reads the key from a pipe or an argument"
                );
                return ExitCode::from(exit_code::ERROR);
            }
            let typed = match rpassword::prompt_password("VirusTotal API key (not shown): ") {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("vetto: cannot read the key: {}", e.kind());
                    return ExitCode::from(exit_code::ERROR);
                }
            };
            let Some(key) = ApiKey::new(typed) else {
                eprintln!(
                    "vetto: that does not look like a VirusTotal key (letters and digits only)"
                );
                return ExitCode::from(exit_code::ERROR);
            };
            credentials::set(&key).map(|()| "Key stored in Windows Credential Manager.")
        }
        ConfigAction::ClearKey => credentials::clear().map(|had| {
            if had {
                "Key removed."
            } else {
                "No key was stored."
            }
        }),
    };
    match result {
        Ok(msg) => {
            eprintln!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vetto: {}", render::esc(&e.message));
            ExitCode::from(exit_code::ERROR)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            paths,
            resume,
            mode,
            json,
            offline,
            performance,
            clamav,
        } => scan_cmd(&paths, resume, mode, json, offline, performance, clamav),
        Command::Report { action } => report_cmd(action),
        Command::Config { action } => config_cmd(action),
        Command::Engines { action } => engines_cmd(action),
        Command::Update { action } => update_cmd(action),
    }
}

/// `update check` exits 0 when up to date, 10 when an update exists, 2 on
/// error. `update install` asks first (unless `--yes`), downloads, checks the
/// SHA-256 and signature, starts the installer and exits.
fn update_cmd(action: UpdateAction) -> ExitCode {
    use std::io::IsTerminal;
    let fail = |e: vetto_core::error::SystemError| {
        eprintln!("vetto: {}", render::esc(&e.message));
        ExitCode::from(exit_code::ERROR)
    };
    let url = update::manifest_url();
    let found = match update::check(&url, update::VERSION) {
        Ok(f) => f,
        Err(e) => return fail(e),
    };
    let Some(u) = found else {
        println!("Vetto {} is the newest version.", update::VERSION);
        return ExitCode::SUCCESS;
    };
    println!(
        "Update available: {} (installed: {}).",
        render::esc(&u.version),
        update::VERSION
    );
    if let Some(n) = &u.notes {
        println!("{}", render::esc(n));
    }
    let yes = match action {
        UpdateAction::Check => return ExitCode::from(10),
        UpdateAction::Install { yes } => yes,
    };
    if !yes {
        if !std::io::stdin().is_terminal() {
            eprintln!("vetto: confirm with --yes when not running in a terminal");
            return ExitCode::from(exit_code::ERROR);
        }
        eprint!("Download and install it now? Vetto will close. [y/N] ");
        let mut answer = String::new();
        if let Err(e) = std::io::stdin().read_line(&mut answer) {
            eprintln!("vetto: cannot read the answer: {e}");
            return ExitCode::from(exit_code::ERROR);
        }
        if !matches!(answer.trim(), "y" | "Y" | "yes" | "s" | "S" | "sim") {
            eprintln!("Not installed.");
            return ExitCode::SUCCESS;
        }
    }
    if ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).is_err() {
        eprintln!("vetto: Ctrl+C will end the process");
    }
    let tenth = AtomicUsize::new(usize::MAX);
    let progress = |done: u64, total: Option<u64>| {
        if let Some(t) = total.filter(|t| *t > 0) {
            let now = (done * 10 / t) as usize;
            if tenth.swap(now, Ordering::Relaxed) != now {
                eprintln!("Downloading: {}%", now * 10);
            }
        }
    };
    let dir = std::env::temp_dir().join("vetto-update");
    let installer = match update::download(&u, &dir, &STOP, &progress) {
        Ok(p) => p,
        Err(Interrupt::Cancelled) => return ExitCode::from(130),
        Err(Interrupt::Failed(e)) => return fail(e),
    };
    eprintln!("SHA-256 and signature match. Starting the installer…");
    match update::install(&installer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_parses_flags() {
        let cli = Cli::try_parse_from([
            "vetto",
            "scan",
            "a b.zip",
            "--json",
            "--offline",
            "--mode",
            "simple",
            "--performance",
            "fast",
            "--clamav",
            "executables",
        ])
        .unwrap();
        match cli.command {
            Command::Scan {
                paths,
                resume,
                json,
                offline,
                mode,
                performance,
                clamav,
            } => {
                assert!(!resume);
                assert!(matches!(performance, PerformanceArg::Fast));
                assert!(matches!(clamav, ClamavArg::Executables));
                assert_eq!(paths, vec![PathBuf::from("a b.zip")]);
                assert!(json && offline);
                assert!(matches!(mode, ModeArg::Simple));
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn scan_requires_a_path() {
        assert!(Cli::try_parse_from(["vetto", "scan"]).is_err());
    }

    /// D13: --resume takes the unfinished scan's own paths and settings.
    #[test]
    fn resume_needs_no_path_and_takes_no_settings() {
        assert!(Cli::try_parse_from(["vetto", "scan", "--resume"]).is_ok());
        assert!(Cli::try_parse_from(["vetto", "scan", "--resume", "--json"]).is_ok());
        for extra in [
            &["x"][..],
            &["--offline"],
            &["--clamav", "off"],
            &["--performance", "fast"],
        ] {
            let mut args = vec!["vetto", "scan", "--resume"];
            args.extend_from_slice(extra);
            assert!(Cli::try_parse_from(args).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn set_key_takes_no_argument() {
        // The key must never travel as an argument (it would land in shell history).
        assert!(Cli::try_parse_from(["vetto", "config", "set-key", "abc"]).is_err());
    }
}
