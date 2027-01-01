import { useCallback, useEffect, useState } from "react";
import { cancelScan, enginesStatus, inTauri, onProgress, resumeScan, scan, updateEngines, windowAction, type ModeChoice } from "./api";
import { detectLang, type Lang } from "./shared/i18n";
import type { ClamavScope, EnginesStatus, Finding, Performance, PendingScan, ScanResult, SavedReport, Stage } from "./types";
import { Icon } from "./icons";
import { LangContext, useT } from "./ui";
import { Home } from "./screens/Home";
import { Scanning } from "./screens/Scanning";
import { Result } from "./screens/Result";
import { Detail } from "./screens/Detail";
import { History } from "./screens/History";
import { Settings, type Theme } from "./screens/Settings";

type View =
  | { name: "home" }
  | { name: "scanning"; inputs: string[] }
  | { name: "result"; result: ScanResult }
  | { name: "detail"; result: ScanResult; finding: Finding; from: "result" | "history" }
  | { name: "history" }
  | { name: "settings" };

function applyTheme(theme: Theme) {
  const dark = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

function Nav(props: { current: "home" | "history" | "settings"; go: (v: View) => void; busy: boolean }) {
  const { t } = useT();
  const items = [
    ["home", t("nav.scan"), Icon.home],
    ["history", t("nav.history"), Icon.hist],
    ["settings", t("nav.settings"), Icon.gear],
  ] as const;
  return (
    <nav className="nav glass" aria-label="Vetto">
      {items.map(([k, label, I]) => (
        <button key={k} aria-current={props.current === k ? "page" : undefined} disabled={props.busy}
          onClick={() => props.go({ name: k } as View)}>
          <I />
          <span>{label}</span>
        </button>
      ))}
    </nav>
  );
}

function WindowControls() {
  const { t } = useT();
  return (
    <div className="winctl">
      <button aria-label={t("window.minimize")} title={t("window.minimize")} onClick={() => void windowAction("minimize")}><Icon.minimize /></button>
      <button aria-label={t("window.maximize")} title={t("window.maximize")} onClick={() => void windowAction("toggleMaximize")}><Icon.maximize /></button>
      <button className="close" aria-label={t("window.close")} title={t("window.close")} onClick={() => void windowAction("close")}><Icon.close /></button>
    </div>
  );
}

export function App() {
  const [lang, setLangState] = useState<Lang>(() => (localStorage.getItem("lang") as Lang | null) ?? detectLang(navigator.language));
  const [theme, setThemeState] = useState<Theme>(() => (localStorage.getItem("theme") as Theme | null) ?? "system");
  const [performance, setPerformanceState] = useState<Performance>(() => {
    const saved = localStorage.getItem("performance");
    return saved === "light" || saved === "fast" ? saved : "balanced";
  });
  const setPerformance = (p: Performance) => {
    localStorage.setItem("performance", p);
    setPerformanceState(p);
  };
  const [clamav, setClamavState] = useState<ClamavScope>(() => {
    const saved = localStorage.getItem("clamav");
    return saved === "executables" || saved === "off" ? saved : "all";
  });
  const setClamav = (c: ClamavScope) => {
    localStorage.setItem("clamav", c);
    setClamavState(c);
  };
  const [view, setView] = useState<View>({ name: "home" });
  const [stages, setStages] = useState<Stage[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const [status, setStatus] = useState<EnginesStatus | null>(null);
  const [dbUpdate, setDbUpdate] = useState<{ running: boolean; error: string | null }>({ running: false, error: null });
  const [fatal, setFatal] = useState<string | null>(null);

  useEffect(() => {
    applyTheme(theme);
    localStorage.setItem("theme", theme);
  }, [theme]);
  useEffect(() => {
    document.documentElement.lang = lang;
    localStorage.setItem("lang", lang);
  }, [lang]);

  const refreshStatus = useCallback(() => {
    enginesStatus().then(setStatus, (e: unknown) => setFatal(String(e)));
  }, []);
  // Re-read on every return to the home screen: the database or key may have changed.
  useEffect(() => {
    if (view.name === "home") refreshStatus();
  }, [view.name, refreshStatus]);

  const downloadDb = useCallback(() => {
    setDbUpdate({ running: true, error: null });
    updateEngines().then(
      () => setDbUpdate({ running: false, error: null }),
      (e: unknown) => setDbUpdate({ running: false, error: String(e) }),
    ).finally(refreshStatus);
  }, [refreshStatus]);

  useEffect(() => {
    let stop: (() => void) | undefined;
    void onProgress((s) => setStages((prev) => [...prev, s])).then((u) => (stop = u));
    return () => stop?.();
  }, []);

  const run = useCallback(async (inputs: string[], go: () => Promise<ScanResult>) => {
    setStages([]);
    setCancelling(false);
    setFatal(null);
    setView({ name: "scanning", inputs });
    try {
      const result = await go();
      setView({ name: "result", result });
    } catch (e) {
      // The command itself failed (not a scan error, which comes back as a report).
      setFatal(String(e));
      setView({ name: "home" });
    }
  }, []);
  // Reads the current Performance and ClamAV settings, not the ones at start-up.
  const start = useCallback(
    (paths: string[], mode: ModeChoice, offline: boolean) => run(paths, () => scan(paths, mode, offline, performance, clamav)),
    [run, performance, clamav],
  );
  // D13: with the settings the unfinished scan was started with.
  const resume = useCallback((p: PendingScan) => run(p.inputs, resumeScan), [run]);

  const current = view.name === "history" ? "history" : view.name === "settings" ? "settings" : "home";
  const busy = view.name === "scanning";

  return (
    <LangContext.Provider value={lang}>
      <div className="app">
        {/* The window has no Windows frame: this header is the title bar. */}
        <header className="top" data-tauri-drag-region>
          <span className="logo" data-tauri-drag-region><Icon.logo />Vetto</span>
          <div className="topseg" data-tauri-drag-region><Nav current={current} go={setView} busy={busy} /></div>
          {inTauri() && <WindowControls />}
        </header>
        <main className="main">
          {fatal && <div className="banner v-r" role="alert">{fatal}</div>}
          {view.name === "home" && (
            <Home status={status} dbUpdate={dbUpdate} onDownloadDb={downloadDb} onStart={(p, m, o) => void start(p, m, o)} onAddKey={() => setView({ name: "settings" })} onResume={(p) => void resume(p)} />
          )}
          {view.name === "scanning" && (
            <Scanning inputs={view.inputs} stages={stages} cancelling={cancelling}
              onCancel={() => {
                setCancelling(true);
                void cancelScan();
              }} />
          )}
          {view.name === "result" && (
            <Result result={view.result}
              onOpen={(f) => setView({ name: "detail", result: view.result, finding: f, from: "result" })}
              onNew={() => setView({ name: "home" })}
              onRetryOffline={() => void start(view.result.report.input, "auto", true)}
              onUpdateDb={() => setView({ name: "settings" })} />
          )}
          {view.name === "detail" && (
            <Detail finding={view.finding} vtStatus={view.result.report.engines.virustotal.status} onBack={() => setView({ name: "result", result: view.result })} />
          )}
          {view.name === "history" && (
            <History onOpen={(s: SavedReport) => setView({ name: "result", result: { report: s.report, savedTo: s.path, saveError: null } })} />
          )}
          {view.name === "settings" && (
            <Settings theme={theme} setTheme={setThemeState} setLang={setLangState} performance={performance} setPerformance={setPerformance} clamav={clamav} setClamav={setClamav} onKeyChange={refreshStatus} />
          )}
        </main>
      </div>
    </LangContext.Provider>
  );
}

