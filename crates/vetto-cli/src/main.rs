//! `vetto` CLI (D1): parses arguments and renders the core's report. No rules here.
//!
//! Commands are defined now so the interface can be reviewed; their behaviour
//! lands with the core (Phase 3). Until then each one fails loudly with exit 2,
//! never with a verdict.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let name = match cli.command {
        Command::Scan { .. } => "scan",
        Command::Report { .. } => "report",
        Command::Engines { .. } => "engines",
        Command::Update { .. } => "update",
        Command::Config { .. } => "config",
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
