//! D4: Microsoft Defender adapter. Calls `MpCmdRun.exe` once per file with
//! `-DisableRemediation`, so Defender reports without acting on the file.
//! Never disables Defender and never adds exclusions.
//!
//! Verified on Windows 11 on 2026-12-21 (architecture.md, "Spike results"):
//! works without admin, ~85 ms per file, reads files the user cannot (it scans
//! as a service), accepts paths over 260 characters. Exit `2` means both
//! "threat found" and "failed", so the output decides. Paths in the output are
//! in the OEM code page and are never read back: each call is one known file.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::process::{self, ProcessOutput};
use super::{EngineOutput, FileOutcome};
use crate::error::{EngineId, GapReason, Interrupt, SystemError, SystemErrorCode};

#[derive(Debug, Clone)]
pub struct DefenderConfig {
    pub mpcmdrun: PathBuf,
    /// Per file.
    pub timeout: Duration,
}

impl Default for DefenderConfig {
    fn default() -> Self {
        let pf = std::env::var_os("ProgramFiles")
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
        Self {
            mpcmdrun: pf.join("Windows Defender").join("MpCmdRun.exe"),
            timeout: Duration::from_secs(10 * 60),
        }
    }
}

fn err(code: SystemErrorCode, msg: impl Into<String>) -> SystemError {
    SystemError::new(code, msg).with_engine(EngineId::Defender)
}

fn unexpected(msg: impl Into<String>) -> SystemError {
    err(SystemErrorCode::EngineUnexpectedOutput, msg)
}

/// The `hr` in `CmdTool: Failed with hr = 0x80070002.`, uppercased.
fn failure_hr(text: &str) -> Option<String> {
    let rest = text.split("Failed with hr = 0x").nth(1)?;
    let hex: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
    (hex.len() == 8).then(|| hex.to_uppercase())
}

/// Threat names from the `LIST OF DETECTED THREATS` block.
fn threats(text: &str) -> Vec<String> {
    let mut names: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter_map(|l| {
            let (key, value) = l.split_once(':')?;
            (key.trim() == "Threat").then(|| value.trim().to_owned())
        })
        .filter(|n| !n.is_empty())
        .collect();
    names.dedup();
    names
}

/// Reads one `MpCmdRun -Scan -ScanType 3 -File <file>` result.
pub fn parse(out: &ProcessOutput) -> Result<FileOutcome, SystemError> {
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    match out.code {
        Some(0)
            if text.contains("found no threats") && !text.contains("LIST OF DETECTED THREATS") =>
        {
            Ok(FileOutcome::Clean)
        }
        Some(0) => Err(unexpected("exit 0 without \"found no threats\"")),
        Some(2) if text.contains("LIST OF DETECTED THREATS") => {
            let names = threats(&text);
            if names.is_empty() || names.iter().any(|n| n.contains(char::is_control)) {
                return Err(unexpected("threat block without a valid threat name"));
            }
            Ok(FileOutcome::Detected {
                label: names.join(", "),
            })
        }
        Some(2) => match failure_hr(&text).as_deref() {
            // File or folder not found: it existed when the inventory ran.
            Some("80070002" | "80070003" | "80508023") => Ok(FileOutcome::Gap {
                reason: GapReason::RemovedDuringScan,
                detail: "defender: file not found".into(),
            }),
            Some("80070005") => Ok(FileOutcome::Gap {
                reason: GapReason::AccessDenied,
                detail: "defender: access denied".into(),
            }),
            // Invalid command line: a bug in Vetto, not in the file.
            Some("80070667") => Err(err(
                SystemErrorCode::Internal,
                "MpCmdRun rejected the command line",
            )),
            Some(hr) => Err(err(
                SystemErrorCode::DefenderUnavailable,
                format!("MpCmdRun failed with hr = 0x{hr}"),
            )),
            None => Err(unexpected("exit 2 without threats or an error code")),
        },
        Some(c) => Err(err(
            SystemErrorCode::EngineCrashed,
            format!("MpCmdRun exit code {c}"),
        )),
        None => Err(err(
            SystemErrorCode::EngineCrashed,
            "MpCmdRun ended without an exit code",
        )),
    }
}

fn args(file: &Path) -> Vec<OsString> {
    vec![
        "-Scan".into(),
        "-ScanType".into(),
        "3".into(),
        "-File".into(),
        file.as_os_str().to_owned(),
        "-DisableRemediation".into(),
    ]
}

/// `0xC000013A` STATUS_CONTROL_C_EXIT: MpCmdRun was stopped from outside (its
/// console closed, a Defender update restarting the service), not by the file.
const INTERRUPTED: i32 = 0xC000_013A_u32 as i32;

/// Whether a run should be tried once more: only an interruption from outside.
fn interrupted(run: &ProcessOutput) -> bool {
    run.code == Some(INTERRUPTED)
}

/// A file that takes longer than this is named in the scan log.
const SLOW: Duration = Duration::from_secs(5);

/// Scans each file (absolute path) on its own. `progress` gets each file's
/// result and the number of files done.
pub fn scan(
    cfg: &DefenderConfig,
    files: &[PathBuf],
    cancel: &AtomicBool,
    progress: super::Progress<'_>,
) -> Result<EngineOutput, Interrupt> {
    if !cfg.mpcmdrun.is_file() {
        return Err(err(
            SystemErrorCode::DefenderUnavailable,
            "MpCmdRun.exe not found",
        )
        .with_path(cfg.mpcmdrun.to_string_lossy())
        .into());
    }
    let mut out = EngineOutput::default();
    for f in files {
        if !f.is_absolute() {
            return Err(SystemError::new(
                SystemErrorCode::Internal,
                "relative path given to defender",
            )
            .into());
        }
        let bytes = std::fs::metadata(f).map_or(0, |m| m.len());
        let started = std::time::Instant::now();
        let once = || {
            process::run(
                EngineId::Defender,
                &cfg.mpcmdrun,
                &args(f),
                file_timeout(cfg.timeout, bytes),
                cancel,
            )
            .map_err(|i| match i {
                Interrupt::Failed(e) => Interrupt::Failed(e.with_path(f.to_string_lossy())),
                other => other,
            })
        };
        let mut run = once()?;
        // Interrupted from outside: one more try, recorded in the scan log. A
        // second interruption is a system error like any other crash.
        if interrupted(&run) {
            crate::obs::event(
                "defender_retry",
                serde_json::json!({ "path": f.to_string_lossy(), "exitCode": run.code }),
            );
            std::thread::sleep(Duration::from_secs(2));
            run = once()?;
        }
        if started.elapsed() >= SLOW {
            crate::obs::event(
                "defender_slow_file",
                serde_json::json!({
                    "path": f.to_string_lossy(),
                    "bytes": bytes,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            );
        }
        let outcome = parse(&run).map_err(|e| e.with_path(f.to_string_lossy()))?;
        let one = EngineOutput {
            results: std::collections::BTreeMap::from([(f.clone(), outcome.clone())]),
        };
        out.results.insert(f.clone(), outcome);
        progress(&one, out.results.len());
    }
    Ok(out)
}

/// Slowest read rate allowed before a scan counts as hung (bytes per second).
const MIN_RATE: u64 = 4 * 1024 * 1024;

/// The base time plus the file's bytes at [`MIN_RATE`]: a 36 GB archive gets
/// about 2.5 hours, a small file the base time.
fn file_timeout(base: Duration, bytes: u64) -> Duration {
    base + Duration::from_secs(bytes / MIN_RATE)
}

#[cfg(test)]
mod tests {
    #[test]
    fn timeout_grows_with_the_file() {
        let base = std::time::Duration::from_secs(600);
        assert_eq!(super::file_timeout(base, 1000), base);
        assert_eq!(
            super::file_timeout(base, 4 * 1024 * 1024 * 1024),
            base + std::time::Duration::from_secs(1024)
        );
    }

    use super::*;

    fn out(code: i32, stdout: &str) -> ProcessOutput {
        ProcessOutput {
            code: Some(code),
            stdout: stdout.replace('\n', "\r\n").into_bytes(),
            stderr: vec![],
        }
    }

    // Real outputs captured on 2026-12-21.
    const CLEAN: &str =
        "Scan starting...\nScan finished.\nScanning C:\\t\\benign.txt found no threats.\n";
    const EICAR: &str = "Scan starting...\nScan finished.\nScanning C:\\t\\eicar.com found 1 threats.\n\n\
<===========================LIST OF DETECTED THREATS==========================>\n\
----------------------------- Threat information ------------------------------\n\
Threat                  : Virus:DOS/EICAR_Test_File\n\
Resources               : 1 total\n\
    file                : C:\\t\\eicar.com\n\
-------------------------------------------------------------------------------\n";
    const MISSING: &str = "CmdTool: Failed with hr = 0x80070002. Check C:\\Users\\x\\AppData\\Local\\Temp\\MpCmdRun.log for more information\n";
    const MISSING_DIR: &str = "Scan starting...\nCmdTool: Failed with hr = 0x80508023. Check C:\\x\\MpCmdRun.log for more information\n";
    const BAD_ARGS: &str = "CmdTool: Failed with hr = 0x80070667. Check C:\\x\\MpCmdRun.log for more information\nCmdTool: Invalid command line argument\n";

    #[test]
    fn clean() {
        assert_eq!(parse(&out(0, CLEAN)).unwrap(), FileOutcome::Clean);
    }

    #[test]
    fn detection_reads_the_threat_name() {
        assert_eq!(
            parse(&out(2, EICAR)).unwrap(),
            FileOutcome::Detected {
                label: "Virus:DOS/EICAR_Test_File".into()
            }
        );
    }

    #[test]
    fn several_threats_are_joined() {
        let text = EICAR.replace(
            "Resources               : 1 total",
            "Resources               : 1 total\nThreat                  : HackTool:Win32/Crack",
        );
        assert_eq!(
            parse(&out(2, &text)).unwrap(),
            FileOutcome::Detected {
                label: "Virus:DOS/EICAR_Test_File, HackTool:Win32/Crack".into()
            }
        );
    }

    #[test]
    fn missing_file_is_a_gap() {
        for text in [MISSING, MISSING_DIR] {
            assert!(matches!(
                parse(&out(2, text)).unwrap(),
                FileOutcome::Gap {
                    reason: GapReason::RemovedDuringScan,
                    ..
                }
            ));
        }
    }

    #[test]
    fn access_denied_is_a_gap() {
        let text = MISSING.replace("80070002", "80070005");
        assert!(matches!(
            parse(&out(2, &text)).unwrap(),
            FileOutcome::Gap {
                reason: GapReason::AccessDenied,
                ..
            }
        ));
    }

    #[test]
    fn invalid_command_line_is_our_bug() {
        assert_eq!(
            parse(&out(2, BAD_ARGS)).unwrap_err().code,
            SystemErrorCode::Internal
        );
    }

    #[test]
    fn other_failures_mean_defender_is_unavailable() {
        // 0x800106BA: the antimalware service is not running.
        let text = MISSING.replace("80070002", "800106ba");
        let e = parse(&out(2, &text)).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::DefenderUnavailable);
        assert!(e.message.contains("0x800106BA"));
    }

    #[test]
    fn ambiguous_output_stops_the_scan() {
        assert_eq!(
            parse(&out(2, "something\n")).unwrap_err().code,
            SystemErrorCode::EngineUnexpectedOutput
        );
        assert_eq!(
            parse(&out(0, "Scan starting...\n")).unwrap_err().code,
            SystemErrorCode::EngineUnexpectedOutput
        );
        let empty_block = "found 1 threats.\n<=====LIST OF DETECTED THREATS=====>\n";
        assert_eq!(
            parse(&out(2, empty_block)).unwrap_err().code,
            SystemErrorCode::EngineUnexpectedOutput
        );
        assert_eq!(
            parse(&out(0, EICAR)).unwrap_err().code,
            SystemErrorCode::EngineUnexpectedOutput
        );
    }

    #[test]
    fn only_an_outside_interruption_is_retried() {
        assert_eq!(INTERRUPTED, -1_073_741_510);
        assert!(interrupted(&out(-1_073_741_510, "")));
        assert!(!interrupted(&out(-1_073_741_819, "")));
        assert!(!interrupted(&out(2, CLEAN)));
        // Interrupted twice: still a crash, never clean.
        assert_eq!(
            parse(&out(INTERRUPTED, "")).unwrap_err().code,
            SystemErrorCode::EngineCrashed
        );
    }

    #[test]
    fn odd_exit_codes_are_crashes() {
        assert_eq!(
            parse(&out(1, CLEAN)).unwrap_err().code,
            SystemErrorCode::EngineCrashed
        );
        let none = ProcessOutput {
            code: None,
            stdout: vec![],
            stderr: vec![],
        };
        assert_eq!(
            parse(&none).unwrap_err().code,
            SystemErrorCode::EngineCrashed
        );
    }

    #[test]
    fn file_is_one_literal_argument() {
        let a = args(Path::new(r"C:\t\x & y; $(z).exe"));
        assert_eq!(a[4], OsString::from(r"C:\t\x & y; $(z).exe"));
        assert_eq!(a.last(), Some(&OsString::from("-DisableRemediation")));
    }

    #[test]
    fn missing_mpcmdrun_is_defender_unavailable() {
        let cfg = DefenderConfig {
            mpcmdrun: PathBuf::from(r"C:\nope\MpCmdRun.exe"),
            timeout: Duration::from_secs(1),
        };
        let r = scan(
            &cfg,
            &[PathBuf::from(r"C:\t\a")],
            &AtomicBool::new(false),
            &|_, _| {},
        );
        assert!(
            matches!(r, Err(Interrupt::Failed(e)) if e.code == SystemErrorCode::DefenderUnavailable)
        );
    }
}
