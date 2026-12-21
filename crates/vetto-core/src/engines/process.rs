//! D4: runs an engine process with an argument vector (never a shell line),
//! a time limit and cancellation. stdout and stderr are drained on their own
//! threads so a chatty engine cannot block on a full pipe.
//!
//! Job Objects (so grandchildren die too) arrive with the Defender adapter;
//! `clamscan.exe` starts no children.

use std::ffi::OsString;
use std::io::Read;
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
    engine: EngineId,
) -> Result<Vec<u8>, SystemError> {
    let fail = |m: String| {
        SystemError::new(SystemErrorCode::EngineUnexpectedOutput, m).with_engine(engine)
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
            .with_engine(engine)),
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
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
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
                .with_engine(engine)
        })?;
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
            .with_engine(engine)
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
                .with_engine(engine)
                .into());
            }
        }
    };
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
}
