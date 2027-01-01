// The only place that talks to the core (through Tauri commands). In a plain
// browser (UI development) it answers with sample data instead.
import type { ClamavScope, EnginesStatus, PendingScan, Performance, SavedReport, ScanResult, Stage, UpdateInfo, UpdateStatus } from "./types";
import { sampleEngines, sampleHistory, sampleReport } from "./mock";

export const inTauri = (): boolean => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export type ModeChoice = "auto" | "simple" | "composite";

export async function scan(paths: string[], mode: ModeChoice, offline: boolean, performance: Performance, clamav: ClamavScope): Promise<ScanResult> {
  if (!inTauri()) {
    await new Promise((r) => setTimeout(r, 1200));
    return { report: { ...sampleReport, input: paths }, savedTo: sampleHistory[0].path, saveError: null };
  }
  return call<ScanResult>("scan", { paths, mode, offline, performance, clamav });
}

/** D13: the scan that stopped before the end; rejects when it cannot be read. */
export async function pendingScan(): Promise<PendingScan | null> {
  if (!inTauri()) return { inputs: ["D:\\SteamLibrary\\steamapps\\common\\Marvel's Spider-Man 2"], startedAt: "2026-12-23T22:10:00Z", done: 812, total: 2400 };
  return call<PendingScan | null>("pending_scan");
}

export async function discardScan(): Promise<void> {
  if (inTauri()) await call("discard_scan");
}

export async function resumeScan(): Promise<ScanResult> {
  if (!inTauri()) {
    await new Promise((r) => setTimeout(r, 1200));
    return { report: { ...sampleReport, resumedFrom: { id: "9778ea99388c", startedAt: "2026-12-23T22:10:00Z", reusedResults: 812 } }, savedTo: sampleHistory[0].path, saveError: null };
  }
  return call<ScanResult>("resume_scan");
}

export async function cancelScan(): Promise<void> {
  if (inTauri()) await call("cancel_scan");
}

export async function onProgress(handler: (s: Stage) => void): Promise<() => void> {
  if (!inTauri()) return () => {};
  const { listen } = await import("@tauri-apps/api/event");
  return listen<Stage>("scan-progress", (e) => handler(e.payload));
}

export async function listReports(): Promise<{ reports: SavedReport[]; unreadable: number }> {
  if (!inTauri()) return { reports: sampleHistory, unreadable: 0 };
  return call("list_reports");
}

export async function enginesStatus(): Promise<EnginesStatus> {
  if (!inTauri()) return sampleEngines;
  return call("engines_status");
}

export async function updateEngines(): Promise<string[]> {
  if (!inTauri()) return ["daily.cvd database is up-to-date"];
  return call("update_engines");
}

export async function setKey(key: string): Promise<void> {
  if (inTauri()) await call("set_key", { key });
}

export async function clearKey(): Promise<boolean> {
  if (!inTauri()) return false;
  return call("clear_key");
}

export async function pick(folder: boolean): Promise<string[]> {
  if (!inTauri()) return [folder ? "D:\\Games\\Example" : "D:\\Downloads\\file.zip"];
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: folder, multiple: !folder });
  if (r === null) return [];
  return Array.isArray(r) ? r : [r];
}

export async function checkUpdate(): Promise<UpdateStatus> {
  if (!inTauri()) {
    await new Promise((r) => setTimeout(r, 600));
    return { current: "0.0.1-dev.6", devChannel: true, available: { version: "0.0.1-dev.7", url: "", sha256: "", signature: "", notes: "- New: check for and install updates from Settings or `vetto update`\n- New: list every file with each engine's answer, and open report files\n- Fixed: Defender no longer stops a scan when MpCmdRun is interrupted" } };
  }
  return call<UpdateStatus>("check_update");
}

/** Downloads, checks and starts the installer; the app then closes. */
export async function installUpdate(update: UpdateInfo): Promise<void> {
  if (!inTauri()) return;
  await call("install_update", { update });
}

export async function onUpdateProgress(handler: (done: number, total: number | null) => void): Promise<() => void> {
  if (!inTauri()) return () => {};
  const { listen } = await import("@tauri-apps/api/event");
  return listen<{ done: number; total: number | null }>("update-progress", (e) => handler(e.payload.done, e.payload.total));
}

/** Asks for a report file (any folder) and reads it through the core. `null`: nothing picked. */
export async function openReport(): Promise<SavedReport | null> {
  if (!inTauri()) return sampleHistory[0];
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ multiple: false, directory: false, filters: [{ name: "Vetto report", extensions: ["json"] }] });
  if (r === null || Array.isArray(r)) return null;
  return call<SavedReport>("open_report", { path: r });
}

/** Own title bar (the window has no Windows frame). */
export async function windowAction(a: "minimize" | "toggleMaximize" | "close"): Promise<void> {
  if (!inTauri()) return;
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  const w = getCurrentWindow();
  if (a === "minimize") await w.minimize();
  else if (a === "toggleMaximize") await w.toggleMaximize();
  else await w.close();
}

export async function onDrop(handler: (paths: string[]) => void): Promise<() => void> {
  if (!inTauri()) return () => {};
  const { getCurrentWebview } = await import("@tauri-apps/api/webview");
  return getCurrentWebview().onDragDropEvent((e) => {
    if (e.payload.type === "drop") handler(e.payload.paths);
  });
}
