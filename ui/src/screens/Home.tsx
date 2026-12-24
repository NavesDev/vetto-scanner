import { useEffect, useState } from "react";
import { discardScan, onDrop, pendingScan, pick, type ModeChoice } from "../api";
import { fileName, formatDate } from "../format";
import { Icon } from "../icons";
import type { EnginesStatus, PendingScan } from "../types";
import { useT } from "../ui";

/** D13: offers to go on with the scan that stopped before the end. */
function Unfinished(props: { onResume: (p: PendingScan) => void }) {
  const { t, lang } = useT();
  const [state, setState] = useState<{ p: PendingScan } | { error: string } | null>(null);
  useEffect(() => {
    pendingScan().then((p) => setState(p && { p }), (e: unknown) => setState({ error: String(e) }));
  }, []);
  if (!state) return null;
  const discard = () => discardScan().then(() => setState(null), (e: unknown) => setState({ error: String(e) }));
  if ("error" in state) {
    return (
      <div className="banner v-a" role="status">
        <span>{t("home.resume.unreadable", { e: state.error })}</span>
        <button className="btn small ghost" onClick={() => void discard()}>{t("home.resume.discard")}</button>
      </div>
    );
  }
  const { p } = state;
  const what = p.inputs.length === 1 ? fileName(p.inputs[0]) : t("home.resume.items", { n: p.inputs.length });
  return (
    <div className="banner glass resume" role="status">
      <span>
        <b>{t("home.resume.title", { what, date: formatDate(p.startedAt, lang) })}</b>
        <br />
        <span className="small">{p.total === null ? t("home.resume.early") : t("home.resume.progress", { done: p.done, total: p.total })}</span>
        <br />
        <span className="small mut">{t("home.resume.how")}</span>
      </span>
      <span className="actions">
        <button className="btn small ghost" onClick={() => void discard()}>{t("home.resume.discard")}</button>
        <button className="btn small" onClick={() => props.onResume(p)}>{t("home.resume.go")}</button>
      </span>
    </div>
  );
}

export function Home(props: {
  status: EnginesStatus | null;
  dbUpdate: { running: boolean; error: string | null };
  onDownloadDb: () => void;
  onStart: (paths: string[], mode: ModeChoice, offline: boolean) => void;
  onAddKey: () => void;
  onResume: (p: PendingScan) => void;
}) {
  const { t } = useT();
  const [mode, setMode] = useState<ModeChoice>("auto");
  const [offline, setOffline] = useState(false);
  const [over, setOver] = useState(false);

  useEffect(() => {
    let stop: (() => void) | undefined;
    void onDrop((paths) => {
      setOver(false);
      if (paths.length > 0) props.onStart(paths, mode, offline);
    }).then((u) => (stop = u));
    return () => stop?.();
  }, [mode, offline, props]);

  const choose = async (folder: boolean) => {
    const paths = await pick(folder);
    if (paths.length > 0) props.onStart(paths, mode, offline);
  };

  return (
    <>
      <h1>{t("home.title")}</h1>
      <p className="mut center">{t("home.subtitle")}</p>
      <Unfinished onResume={props.onResume} />
      <div
        className={`drop glass${over ? " over" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
      >
        <Icon.home />
        <h3 style={{ marginTop: 12 }}>{t("home.drop")}</h3>
        <p className="mut small">{t("home.or")}</p>
        <div className="actions">
          <button className="btn" onClick={() => void choose(false)}>{t("home.chooseFiles")}</button>
          <button className="btn ghost" onClick={() => void choose(true)}>{t("home.chooseFolder")}</button>
        </div>
      </div>
      <div className="opts">
        <span className="mut small">{t("home.mode")}</span>
        <div className="seg glass" role="group" aria-label={t("home.mode")}>
          {(["auto", "simple", "composite"] as const).map((m) => (
            <button key={m} aria-pressed={mode === m} onClick={() => setMode(m)}>
              {t(`home.mode.${m}`)}
            </button>
          ))}
        </div>
        <label className="check small">
          <input type="checkbox" checked={offline} onChange={(e) => setOffline(e.target.checked)} />
          {t("home.offline")}
        </label>
      </div>
      {props.status && !props.status.clamav.version && (
        <div className="banner v-r" role="alert">
          <Icon.error />
          <span><b>{t("home.clamavMissing")}</b><br /><code>{props.status.clamav.clamscan}</code></span>
        </div>
      )}
      {props.status?.clamav.version && props.status.clamav.dailyVersion === null && (
        <div className="banner v-a" role="status">
          <Icon.suspicious />
          <span>
            <b>{t("home.noDb")}</b><br />{t("home.noDb.detail")}{" "}
            <button className="link" onClick={props.onDownloadDb} disabled={props.dbUpdate.running}>
              {props.dbUpdate.running ? t("settings.clamav.updating") : t("home.noDb.download")}
            </button>
            {props.dbUpdate.error && <><br />{t("common.error")}: {props.dbUpdate.error}</>}
          </span>
        </div>
      )}
      {props.status && !props.status.defender.found && (
        <div className="banner v-r" role="alert">
          <Icon.error />
          <span><b>{t("home.defenderMissing")}</b></span>
        </div>
      )}
      {props.status && props.status.virustotal.keySource === null && !offline && (
        <div className="banner v-n">
          <Icon.key />
          <span>
            {t("home.noKey")}{" "}
            <button className="link" onClick={props.onAddKey}>{t("home.addKey")}</button>
          </span>
        </div>
      )}
    </>
  );
}
