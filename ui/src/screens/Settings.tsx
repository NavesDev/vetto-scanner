import { useCallback, useEffect, useState } from "react";
import { checkUpdate, clearKey, enginesStatus, installUpdate, onUpdateProgress, setKey, updateEngines } from "../api";
import type { Lang } from "../shared/i18n";
import type { ClamavScope, EnginesStatus, Performance, UpdateStatus } from "../types";
import { formatDate, noteLines } from "../format";
import { useT } from "../ui";

export type Theme = "light" | "dark" | "system";

export function Settings(props: {
  theme: Theme;
  setTheme: (t: Theme) => void;
  setLang: (l: Lang) => void;
  performance: Performance;
  setPerformance: (p: Performance) => void;
  clamav: ClamavScope;
  setClamav: (c: ClamavScope) => void;
  onKeyChange: () => void;
}) {
  const { t, lang } = useT();
  const [status, setStatus] = useState<EnginesStatus | null>(null);
  const [key, setKeyText] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [updating, setUpdating] = useState(false);

  const refresh = useCallback(() => {
    enginesStatus().then(setStatus, (e: unknown) => setMsg({ ok: false, text: String(e) }));
  }, []);
  useEffect(refresh, [refresh]);

  const run = async (f: () => Promise<string>) => {
    try {
      setMsg({ ok: true, text: await f() });
    } catch (e) {
      setMsg({ ok: false, text: String(e) });
    }
    refresh();
    props.onKeyChange();
  };

  const source = status?.virustotal.keySource;
  return (
    <>
      <h1>{t("settings.title")}</h1>
      {msg && <div className={`banner ${msg.ok ? "v-g" : "v-r"}`} role="status">{msg.text}</div>}
      <div className="card glass" style={{ marginTop: 14 }}>
        <h3>{t("settings.vt")}</h3>
        <form
          className="field"
          onSubmit={(e) => {
            e.preventDefault();
            const k = key.trim();
            setKeyText("");
            void run(async () => {
              await setKey(k);
              return t("settings.vt.saved");
            });
          }}
        >
          <input type="password" autoComplete="off" spellCheck={false} value={key} onChange={(e) => setKeyText(e.target.value)}
            aria-label={t("settings.vt.keyLabel")} placeholder={t("settings.vt.keyLabel")} />
          <button className="btn small" type="submit" disabled={key.trim() === ""}>{t("settings.vt.save")}</button>
        </form>
        <p className="small mut">
          {source === "environment" ? t("settings.vt.fromEnv") : source === "credential_manager" ? t("settings.vt.stored") : t("settings.vt.none")}
          {source === "credential_manager" && (
            <>
              {" "}
              <button className="link" onClick={() => void run(async () => ((await clearKey()) ? t("settings.vt.removed") : t("settings.vt.none")))}>
                {t("settings.vt.clear")}
              </button>
            </>
          )}
        </p>
      </div>
      <div className="card glass" style={{ marginTop: 12 }}>
        <div className="set">
          <span>
            {t("settings.clamav")} {status?.clamav.version ?? ""}
            <br />
            <span className="small mut">
              {!status ? "" : !status.clamav.version ? t("settings.clamav.missing")
                : status.clamav.databaseBuiltAt ? t("settings.clamav.db", { date: formatDate(status.clamav.databaseBuiltAt, lang) })
                : t("settings.clamav.noDb")}
            </span>
          </span>
          <button className="btn ghost small" disabled={updating || !status?.clamav.version}
            onClick={() => {
              setUpdating(true);
              void run(async () => (await updateEngines()).join("\n")).finally(() => setUpdating(false));
            }}>
            {updating ? t("settings.clamav.updating") : t("settings.clamav.update")}
          </button>
        </div>
        <div className="set">
          <span>{t("settings.defender")}</span>
          <span className={`pill ${status?.defender.found ? "v-g" : "v-r"}`}>
            {status ? (status.defender.found ? t("settings.defender.ok") : t("settings.defender.missing")) : ""}
          </span>
        </div>
        <div className="set">
          <span>
            {t("settings.performance")}
            <br />
            <span className="small mut">{t(`settings.performance.${props.performance}.hint`)}</span>
          </span>
          <div className="seg glass" role="group" aria-label={t("settings.performance")}>
            {(["light", "balanced", "fast"] as const).map((p) => (
              <button key={p} aria-pressed={props.performance === p} onClick={() => props.setPerformance(p)}>{t(`settings.performance.${p}`)}</button>
            ))}
          </div>
        </div>
        <div className="set">
          <span>
            {t("settings.clamav")}
            <br />
            <span className="small mut">{t(`settings.clamav.${props.clamav}.hint`)}</span>
          </span>
          <div className="seg glass" role="group" aria-label={t("settings.clamav")}>
            {(["all", "executables", "off"] as const).map((c) => (
              <button key={c} aria-pressed={props.clamav === c} onClick={() => props.setClamav(c)}>{t(`settings.clamav.${c}`)}</button>
            ))}
          </div>
        </div>
        <div className="set">
          <span>{t("settings.theme")}</span>
          <div className="seg glass" role="group" aria-label={t("settings.theme")}>
            {(["light", "dark", "system"] as const).map((m) => (
              <button key={m} aria-pressed={props.theme === m} onClick={() => props.setTheme(m)}>{t(`settings.theme.${m}`)}</button>
            ))}
          </div>
        </div>
        <div className="set">
          <span>{t("settings.language")}</span>
          <div className="seg glass" role="group" aria-label={t("settings.language")}>
            <button aria-pressed={lang === "pt-BR"} onClick={() => props.setLang("pt-BR")}>Português</button>
            <button aria-pressed={lang === "en"} onClick={() => props.setLang("en")}>English</button>
          </div>
        </div>
      </div>
      <Updates />
    </>
  );
}

/** D11: checks only when asked; installing needs a second click. */
function Updates() {
  const { t } = useT();
  const [state, setState] = useState<
    | { s: "idle" }
    | { s: "checking" }
    | { s: "done"; u: UpdateStatus }
    | { s: "confirm"; u: UpdateStatus }
    | { s: "installing"; pct: number | null }
    | { s: "error"; text: string }
  >({ s: "idle" });

  useEffect(() => {
    let off: (() => void) | undefined;
    void onUpdateProgress((done, total) => setState({ s: "installing", pct: total ? Math.floor((done * 100) / total) : null })).then((f) => (off = f));
    return () => off?.();
  }, []);

  const check = () => {
    setState({ s: "checking" });
    checkUpdate().then((u) => setState({ s: "done", u }), (e: unknown) => setState({ s: "error", text: String(e) }));
  };
  const install = (u: UpdateStatus) => {
    if (!u.available) return;
    setState({ s: "installing", pct: null });
    installUpdate(u.available).catch((e: unknown) => setState({ s: "error", text: String(e) }));
  };

  return (
    <div className="card glass" style={{ marginTop: 14 }}>
      <h3>{t("settings.updates")}</h3>
      <div className="set">
        <span>
          {state.s === "done" || state.s === "confirm" ? t("settings.updates.current", { v: state.u.current }) : t("settings.updates.hint")}
          <br />
          <span className="small mut">
            {state.s === "checking" && t("settings.updates.checking")}
            {state.s === "done" && (state.u.available ? t("settings.updates.available", { v: state.u.available.version }) : t("settings.updates.newest"))}
            {state.s === "confirm" && t("settings.updates.confirm")}
            {state.s === "installing" && (state.pct === null ? t("settings.updates.downloading") : t("settings.updates.progress", { p: state.pct }))}
            {state.s === "error" && <span className="v-r">{state.text}</span>}
          </span>
        </span>
        {state.s === "done" && state.u.available ? (
          <button className="btn small" onClick={() => setState({ s: "confirm", u: state.u })}>{t("settings.updates.install")}</button>
        ) : state.s === "confirm" ? (
          <span className="actions">
            <button className="btn small ghost" onClick={() => setState({ s: "done", u: state.u })}>{t("settings.updates.cancel")}</button>
            <button className="btn small" onClick={() => install(state.u)}>{t("settings.updates.installNow")}</button>
          </span>
        ) : (
          <button className="btn small ghost" disabled={state.s === "checking" || state.s === "installing"} onClick={check}>{t("settings.updates.check")}</button>
        )}
      </div>
      {(state.s === "done" || state.s === "confirm") && state.u.available && noteLines(state.u.available.notes).length > 0 && (
        <div className="notes">
          <b className="small">{t("settings.updates.notes", { v: state.u.available.version })}</b>
          <ul className="small">
            {noteLines(state.u.available.notes).map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}
    </div>
  );
}
