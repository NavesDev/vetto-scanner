//! `vetto` CLI (D1): parses arguments and renders the core's report. No rules here.
//!
//! `scan` works. The other commands are defined so the interface can be
//! reviewed; until they land each one fails loudly with exit 2, never with a
//! verdict.

mod render;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use vetto_core::clock::SystemClock;
use vetto_core::engines::clamav::ClamavConfig;
use vetto_core::engines::defender::DefenderConfig;
use vetto_core::engines::virustotal::client::{ApiKey, PUBLIC_API, VtClient};
use vetto_core::inventory::InventoryConfig;
use vetto_core::platform::credentials;
use vetto_core::platform::signature::SignatureConfig;
use vetto_core::report::Mode;
use vetto_core::scan::{self, ScanConfig, Services, Stage, VtUnused};
use vetto_core::store;
use vetto_core::verdict::exit_code;

#[derive(Parser, Debug)]
#[command(
    name = "vetto",
    version,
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
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
        mode: ModeArg,
        /// Print only the JSON report on stdout; progress goes to stderr.
        #[arg(long)]
        json: bool,
        /// Skip VirusTotal; local engines only.
        #[arg(long)]
        offline: bool,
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

fn local_app_data() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join("Vetto")
}

/// Where things live. Environment variables override the defaults (for tests and portable use).
fn env_path(var: &str, default: impl FnOnce() -> PathBuf) -> PathBuf {
    std::env::var_os(var).map_or_else(default, PathBuf::from)
}

fn reports_dir() -> PathBuf {
    env_path("VETTO_REPORTS_DIR", || local_app_data().join("reports"))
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

fn scan_cmd(paths: &[PathBuf], mode: ModeArg, json: bool, offline: bool) -> ExitCode {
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
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_default();
    let clamav_dir = env_path("VETTO_CLAMAV_DIR", || exe_dir.join("clamav"));
    let clamav_db = env_path("VETTO_CLAMAV_DB", || {
        local_app_data().join("clamav").join("db")
    });
    let reports = reports_dir();

    // The key comes only from the environment for now (keyring later, D6). Never printed.
    let key = if offline {
        None
    } else {
        std::env::var("VT_API_KEY").ok().and_then(ApiKey::new)
    };
    let vt_unused = if offline {
        VtUnused::Offline
    } else {
        VtUnused::NotConfigured
    };
    let client = key.map(|k| VtClient::new(PUBLIC_API, k, Duration::from_secs(30)));

    let cfg = ScanConfig {
        clamav: ClamavConfig::new(clamav_dir.join("clamscan.exe"), clamav_db),
        defender: DefenderConfig::default(),
        inventory: InventoryConfig::default(),
        signature: SignatureConfig::default(),
        mode: match mode {
            ModeArg::Auto => None,
            ModeArg::Simple => Some(Mode::Simple),
            ModeArg::Composite => Some(Mode::Composite),
        },
        vt_unused,
    };
    let progress = |s: Stage| {
        let msg = match s {
            Stage::Inventory => "Listing files…".to_owned(),
            Stage::Signatures { files } => format!("Signatures: checking {files} file(s)…"),
            Stage::Clamav { files } => format!("ClamAV: checking {files} file(s)…"),
            Stage::Defender { files } => format!("Defender: checking {files} file(s)…"),
            Stage::VirusTotal { hashes } => {
                format!("VirusTotal: looking up {hashes} hash(es), 4 per minute…")
            }
            Stage::Verdict => "Deciding verdicts…".to_owned(),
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
        Ok(p) => eprintln!("Report: {}", render::esc(&p.to_string_lossy())),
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
    let name = match cli.command {
        Command::Scan {
            paths,
            mode,
            json,
            offline,
        } => return scan_cmd(&paths, mode, json, offline),
        Command::Report { action } => return report_cmd(action),
        Command::Config { action } => return config_cmd(action),
        Command::Engines { .. } => "engines",
        Command::Update { .. } => "update",
    };
    eprintln!("vetto: `{name}` is not implemented yet");
    ExitCode::from(exit_code::ERROR)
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
        ])
        .unwrap();
        match cli.command {
            Command::Scan {
                paths,
                json,
                offline,
                mode,
            } => {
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

    #[test]
    fn set_key_takes_no_argument() {
        // The key must never travel as an argument (it would land in shell history).
        assert!(Cli::try_parse_from(["vetto", "config", "set-key", "abc"]).is_err());
    }
}
