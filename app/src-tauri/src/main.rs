//! Vetto desktop app (D1): Tauri commands that call the core and hand its
//! results to the UI. No rules here: the UI only renders `ScanReport`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tauri::{AppHandle, Emitter};
use vetto_core::clock::{Clock, SystemClock};
use vetto_core::engines::freshclam;
use vetto_core::engines::virustotal::client::ApiKey;
use vetto_core::error::{Interrupt, SystemError};
use vetto_core::locations;
use vetto_core::platform::credentials;
use vetto_core::report::{ClamavScope, Mode, ScanReport};
use vetto_core::resume::{self, Saved};
use vetto_core::scan::{self, Performance, Services, Stage};
use vetto_core::setup::{self, EnginesStatus};
use vetto_core::store;
use vetto_core::update::{self, Update};

/// Cancel flag for the running scan or database update.
static STOP: AtomicBool = AtomicBool::new(false);
/// One scan at a time: engines and the VirusTotal queue are shared.
static BUSY: AtomicBool = AtomicBool::new(false);

struct BusyGuard;

impl BusyGuard {
    fn take() -> Result<Self, String> {
        if BUSY.swap(true, Ordering::SeqCst) {
            return Err("A scan or update is already running.".to_owned());
        }
        STOP.store(false, Ordering::SeqCst);
        Ok(Self)
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn msg(e: &SystemError) -> String {
    e.message.clone()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanResult {
    report: ScanReport,
    /// D9: the report is always written; if that fails the UI says so.
    saved_to: Option<String>,
    save_error: Option<String>,
}

#[tauri::command]
async fn scan(
    app: AppHandle,
    paths: Vec<String>,
    mode: String,
    offline: bool,
    performance: Performance,
    clamav: ClamavScope,
) -> Result<ScanResult, String> {
    let mode = match mode.as_str() {
        "auto" => None,
        "simple" => Some(Mode::Simple),
        "composite" => Some(Mode::Composite),
        other => return Err(format!("unknown mode: {other}")),
    };
    let mut inputs = Vec::with_capacity(paths.len());
    for p in paths {
        let abs = std::path::absolute(PathBuf::from(&p))
            .map_err(|e| format!("cannot resolve a path: {}", e.kind()))?;
        inputs.push(abs);
    }
    if inputs.is_empty() {
        return Err("Nothing to scan.".to_owned());
    }
    let settings = resume::Settings {
        inputs,
        mode,
        offline,
        performance,
        clamav_scope: clamav,
    };
    run_scan(app, settings, None).await
}

/// D13: the scan that stopped before the end, as the UI shows it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingScan {
    inputs: Vec<String>,
    started_at: String,
    /// Files Defender had answered for, out of `total` (when the inventory finished).
    done: u64,
    total: Option<u64>,
    settings: resume::Settings,
}

/// `Ok(None)`: nothing to resume. `Err`: there is one but it cannot be read.
#[tauri::command]
fn pending_scan() -> Result<Option<PendingScan>, String> {
    Ok(setup::pending_scan(SystemClock.unix_now())
        .map_err(|e| msg(&e))?
        .map(|s| PendingScan {
            inputs: s
                .settings
                .inputs
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            started_at: s.started_at.clone(),
            done: s.done(),
            total: s.unique,
            settings: s.settings,
        }))
}

#[tauri::command]
fn discard_scan() -> Result<(), String> {
    setup::discard_pending().map_err(|e| format!("cannot delete the unfinished scan: {e}"))
}

/// Goes on with the unfinished scan, with its own settings.
#[tauri::command]
async fn resume_scan(app: AppHandle) -> Result<ScanResult, String> {
    let from = setup::pending_scan(SystemClock.unix_now())
        .map_err(|e| msg(&e))?
        .ok_or_else(|| "There is no unfinished scan to resume.".to_owned())?;
    let settings = from.settings.clone();
    run_scan(app, settings, Some(from)).await
}

async fn run_scan(
    app: AppHandle,
    settings: resume::Settings,
    from: Option<Saved>,
) -> Result<ScanResult, String> {
    let guard = BusyGuard::take()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let key = if settings.offline {
            None
        } else {
            setup::vt_key().map_err(|e| msg(&e))?.map(|(k, _)| k)
        };
        let client = key.map(setup::vt_client);
        let inputs = settings.inputs.clone();
        let cfg = setup::resumable_config(settings, from);
        let progress = |s: Stage| {
            // A UI that cannot receive progress still gets the final report.
            let _ = app.emit("scan-progress", s);
        };
        let svc = Services {
            virustotal: client.as_ref().map(|c| c as _),
            clock: &SystemClock,
            progress: &progress,
        };
        let report = scan::run(&inputs, &cfg, &svc, &STOP);
        let (saved_to, save_error) = match scan::write_report(&report, &locations::reports()) {
            Ok(p) => (Some(p.to_string_lossy().into_owned()), None),
            Err(e) => (None, Some(msg(&e))),
        };
        Ok(ScanResult {
            report,
            saved_to,
            save_error,
        })
    })
    .await
    .map_err(|e| format!("the scan task failed: {e}"))?
}

#[tauri::command]
fn cancel_scan() {
    STOP.store(true, Ordering::SeqCst);
}

#[derive(Serialize)]
struct SavedReport {
    path: String,
    report: ScanReport,
}

#[derive(Serialize)]
struct History {
    reports: Vec<SavedReport>,
    unreadable: usize,
}

#[tauri::command]
async fn list_reports() -> Result<History, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let l = store::list(&locations::reports()).map_err(|e| msg(&e))?;
        Ok(History {
            unreadable: l.unreadable.len(),
            reports: l
                .reports
                .into_iter()
                .map(|s| SavedReport {
                    path: s.path.to_string_lossy().into_owned(),
                    report: s.report,
                })
                .collect(),
        })
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))?
}

/// A report file the user picked (from any folder, another computer's too).
#[tauri::command]
async fn open_report(path: String) -> Result<SavedReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let report = store::open(&PathBuf::from(&path)).map_err(|e| msg(&e))?;
        Ok(SavedReport { path, report })
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))?
}

#[tauri::command]
async fn engines_status() -> Result<EnginesStatus, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let never = AtomicBool::new(false);
        setup::engines_status(&never).map_err(|e| msg(&e))
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))?
}

#[tauri::command]
async fn update_engines() -> Result<Vec<String>, String> {
    let guard = BusyGuard::take()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        match freshclam::update(&setup::freshclam_config(), &STOP) {
            Ok(lines) => Ok(lines),
            Err(Interrupt::Cancelled) => Err("Cancelled.".to_owned()),
            Err(Interrupt::Failed(e)) => Err(msg(&e)),
        }
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))?
}

/// D6: the key goes to Credential Manager and is never logged or sent back.
#[tauri::command]
async fn set_key(key: String) -> Result<(), String> {
    let key = ApiKey::new(key)
        .ok_or_else(|| "That does not look like a VirusTotal API key.".to_owned())?;
    tauri::async_runtime::spawn_blocking(move || credentials::set(&key).map_err(|e| msg(&e)))
        .await
        .map_err(|e| format!("the task failed: {e}"))?
}

#[tauri::command]
async fn clear_key() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(|| credentials::clear().map_err(|e| msg(&e)))
        .await
        .map_err(|e| format!("the task failed: {e}"))?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateStatus {
    current: String,
    dev_channel: bool,
    /// `None`: this is the newest version.
    available: Option<Update>,
}

/// D11: only when the user asks (Settings, "Check for updates").
#[tauri::command]
async fn check_update() -> Result<UpdateStatus, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let available =
            update::check(&update::manifest_url(), update::VERSION).map_err(|e| msg(&e))?;
        Ok(UpdateStatus {
            current: update::VERSION.to_owned(),
            dev_channel: update::DEV_CHANNEL,
            available,
        })
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))?
}

/// Downloads the update the user confirmed, checks SHA-256 and signature,
/// starts the installer and closes the app so it can replace the files.
/// Progress goes to the UI as `update-progress` ({done, total}).
#[tauri::command]
async fn install_update(app: AppHandle, update: Update) -> Result<(), String> {
    let guard = BusyGuard::take()?;
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let progress = |done: u64, total: Option<u64>| {
            // A UI that cannot show progress still gets the result.
            let _ = handle.emit(
                "update-progress",
                serde_json::json!({ "done": done, "total": total }),
            );
        };
        let dir = std::env::temp_dir().join("vetto-update");
        let installer = match update::download(&update, &dir, &STOP, &progress) {
            Ok(p) => p,
            Err(Interrupt::Cancelled) => return Err("Cancelled.".to_owned()),
            Err(Interrupt::Failed(e)) => return Err(msg(&e)),
        };
        update::install(&installer).map_err(|e| msg(&e))
    })
    .await
    .map_err(|e| format!("the task failed: {e}"))??;
    app.exit(0);
    Ok(())
}

fn main() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan,
            cancel_scan,
            pending_scan,
            discard_scan,
            resume_scan,
            list_reports,
            open_report,
            engines_status,
            update_engines,
            set_key,
            clear_key,
            check_update,
            install_update
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("vetto-app: {e}");
        std::process::exit(1);
    }
}
