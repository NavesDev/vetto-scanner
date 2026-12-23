//! D4: runs an engine process with an argument vector (never a shell line),
//! a time limit and cancellation. stdout and stderr are drained on their own
//! threads so a chatty engine cannot block on a full pipe.
//!
//! Also runs helper tools that are not engines (the signature check), with
//! input on stdin so file names never go through a command line.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::{EngineId, Interrupt, SystemError, SystemErrorCode};

const POLL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    /// `None` when the process ended without an exit code.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn drain(mut pipe: impl Read + Send + 'static) -> JoinHandle<std::io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        pipe.read_to_end(&mut buf)?;
        Ok(buf)
    })
}

fn join(
    handle: Option<JoinHandle<std::io::Result<Vec<u8>>>>,
    engine: Option<EngineId>,
) -> Result<Vec<u8>, SystemError> {
    let fail = |m: String| {
        SystemError::new(SystemErrorCode::EngineUnexpectedOutput, m).with_engine_opt(engine)
    };
    match handle {
        None => Ok(Vec::new()),
        Some(h) => match h.join() {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(fail(format!("could not read engine output: {e}"))),
            Err(_) => Err(SystemError::new(
                SystemErrorCode::Internal,
                "output reader thread panicked",
            )
            .with_engine_opt(engine)),
        },
    }
}

fn stop(child: &mut Child) {
    // Best effort: the process may have exited between the check and the kill.
    // A failure here is reported by the caller through the outcome it returns.
    if child.kill().is_ok() {
        let _reaped = child.wait();
    }
}

/// Runs `program` with `args` and returns its output, or stops it on timeout
/// (`engine_timeout`) or cancellation.
pub fn run(
    engine: EngineId,
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<ProcessOutput, Interrupt> {
    run_inner(Some(engine), program, args, None, timeout, cancel)
}

/// Runs a helper tool that is not an engine, writing `input` to its stdin.
pub fn run_tool(
    program: &Path,
    args: &[OsString],
    input: Vec<u8>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<ProcessOutput, Interrupt> {
    run_inner(None, program, args, Some(input), timeout, cancel)
}

/// Runs the process and writes one `process` event to the scan log: what ran,
/// for how long, and how it ended (with the start of its error output).
fn run_inner(
    engine: Option<EngineId>,
    program: &Path,
    args: &[OsString],
    input: Option<Vec<u8>>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<ProcessOutput, Interrupt> {
    let started = Instant::now();
    let r = run_process(engine, program, args, input, timeout, cancel);
    let name = program
        .file_name()
        .map_or_else(|| program.to_string_lossy(), |n| n.to_string_lossy())
        .into_owned();
    let mut ev = serde_json::json!({
        "engine": engine,
        "program": name,
        "args": args.len(),
        "durationMs": started.elapsed().as_millis() as u64,
        "timeoutS": timeout.as_secs(),
    });
    match &r {
        Ok(o) => {
            ev["exitCode"] = serde_json::json!(o.code);
            ev["stdoutBytes"] = serde_json::json!(o.stdout.len());
            if !o.stderr.is_empty() {
                ev["stderr"] = serde_json::json!(crate::obs::text(&o.stderr));
            }
        }
        Err(Interrupt::Cancelled) => ev["outcome"] = serde_json::json!("cancelled"),
        Err(Interrupt::Failed(e)) => {
            ev["outcome"] = serde_json::json!("failed");
            ev["error"] = serde_json::json!({ "code": e.code, "message": e.message });
        }
    }
    crate::obs::event("process", ev);
    r
}

fn run_process(
    engine: Option<EngineId>,
    program: &Path,
    args: &[OsString],
    input: Option<Vec<u8>>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<ProcessOutput, Interrupt> {
    let mut cmd = Command::new(program);
    // No console window per engine run: from the app (which has no console)
    // each run would flash one, and closing it kills the engine with
    // STATUS_CONTROL_C_EXIT. Output still comes through the pipes.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let code = if e.kind() == std::io::ErrorKind::NotFound {
                SystemErrorCode::EngineMissing
            } else {
                SystemErrorCode::EngineCrashed
            };
            SystemError::new(code, format!("cannot start {}: {e}", program.display()))
                .with_engine_opt(engine)
        })?;
    let writer = match (child.stdin.take(), input) {
        (Some(mut pipe), Some(bytes)) => Some(thread::spawn(move || pipe.write_all(&bytes))),
        _ => None,
    };
    let out = child.stdout.take().map(drain);
    let err = child.stderr.take().map(drain);

    let started = Instant::now();
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            stop(&mut child);
            return Err(Interrupt::Cancelled);
        }
        if started.elapsed() >= timeout {
            stop(&mut child);
            return Err(SystemError::new(
                SystemErrorCode::EngineTimeout,
                format!("no answer after {} s", timeout.as_secs()),
            )
            .with_engine_opt(engine)
            .into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(POLL),
            Err(e) => {
                stop(&mut child);
                return Err(SystemError::new(
                    SystemErrorCode::EngineCrashed,
                    format!("cannot wait for engine: {e}"),
                )
                .with_engine_opt(engine)
                .into());
            }
        }
    };
    if let Some(w) = writer {
        match w.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(SystemError::new(
                    SystemErrorCode::EngineCrashed,
                    format!("could not send input: {e}"),
                )
                .with_engine_opt(engine)
                .into());
            }
            Err(_) => {
                return Err(SystemError::new(
                    SystemErrorCode::Internal,
                    "input writer thread panicked",
                )
                .into());
            }
        }
    }
    Ok(ProcessOutput {
        code: status.code(),
        stdout: join(out, engine)?,
        stderr: join(err, engine)?,
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cmd() -> PathBuf {
        PathBuf::from(
            std::env::var_os("ComSpec").unwrap_or_else(|| "C:\\Windows\\System32\\cmd.exe".into()),
        )
    }

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn captures_stdout_stderr_and_code() {
        let o = run(
            EngineId::Clamav,
            &cmd(),
            &args(&["/C", "echo out& echo err 1>&2& exit 3"]),
            LONG,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(o.code, Some(3));
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "out");
        assert_eq!(String::from_utf8_lossy(&o.stderr).trim(), "err");
    }

    #[test]
    fn missing_program_is_engine_missing() {
        let r = run(
            EngineId::Clamav,
            Path::new("C:\\nope\\clamscan.exe"),
            &[],
            LONG,
            &AtomicBool::new(false),
        );
        match r {
            Err(Interrupt::Failed(e)) => {
                assert_eq!(e.code, SystemErrorCode::EngineMissing);
                assert_eq!(e.engine, Some(EngineId::Clamav));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn timeout_kills_and_reports() {
        let t = Instant::now();
        let r = run(
            EngineId::Defender,
            &cmd(),
            &args(&["/C", "ping -n 30 127.0.0.1 >nul"]),
            Duration::from_millis(300),
            &AtomicBool::new(false),
        );
        assert!(matches!(r, Err(Interrupt::Failed(e)) if e.code == SystemErrorCode::EngineTimeout));
        assert!(t.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn cancel_kills_and_reports() {
        let r = run(
            EngineId::Clamav,
            &cmd(),
            &args(&["/C", "ping -n 30 127.0.0.1 >nul"]),
            LONG,
            &AtomicBool::new(true),
        );
        assert_eq!(r, Err(Interrupt::Cancelled));
    }

    #[test]
    fn large_output_does_not_deadlock() {
        let o = run(
            EngineId::Clamav,
            &cmd(),
            &args(&["/C", "for /L %i in (1,1,20000) do @echo line %i"]),
            LONG,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(o.stdout.len() > 100_000);
    }

    #[test]
    fn tool_reads_its_input_from_stdin() {
        let input = "ação & $(x)\r\n".as_bytes().to_vec();
        let out = run_tool(
            &cmd(),
            &args(&["/C", "more"]),
            input,
            Duration::from_secs(10),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(out.code, Some(0));
        assert!(!out.stdout.is_empty());
    }
}
