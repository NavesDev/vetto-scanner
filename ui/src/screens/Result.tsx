import type { Key } from "../shared/i18n";
import { useState } from "react";
import type { Check, Finding, ScanResult } from "../types";
import { fileName, formatDate, outcomeOf, toneOf, vtCheckCount, vtCount } from "../format";
import { OutcomeIcon, Pill, useT } from "../ui";

function EngineCard(props: { name: Key; status: string; hint: string }) {
  const { t } = useT();
  const ok = props.status === "completed";
  const tone = ok ? "v-g" : props.status === "failed" ? "v-r" : props.status === "partial" || props.status === "quota_exhausted" ? "v-a" : "v-n";
  return (
    <div className="eng glass">
      <b>{t(props.name)}</b>
      <span className={`pill ${tone}`}>{t(`engine.status.${props.status}` as Key)}</span>
      <div className="mut small" style={{ marginTop: 6 }}>{props.hint}</div>
    </div>
  );
}

/** "ClamAV: nothing found · Defender: … · VirusTotal: 0 / 70" from a file's checks. */
export function checksLine(f: Finding, t: ReturnType<typeof useT>["t"]): string {
  const c = f.checks;
  if (!c) return "";
  const one = (k: Check) => t(`check.${k}` as Key);
  const vt = (c.virustotal === "clean" || c.virustotal === "detected") && vtCheckCount(c) ? vtCheckCount(c) : one(c.virustotal);
  return `ClamAV: ${one(c.clamav)} · Defender: ${one(c.defender)} · VirusTotal: ${vt}`;
}

function summaryLine(f: Finding, t: ReturnType<typeof useT>["t"]): string {
  const r = f.reasons.find((x) => x.source !== "virustotal" || x.detected !== undefined) ?? f.reasons[0];
  if (!r) return checksLine(f, t);
  const parts = [t(`category.${r.category}` as Key)];
  if (r.label) parts.push(r.label);
  return parts.join(" · ");
}

export function Result(props: {
  result: ScanResult;
  onOpen: (f: Finding) => void;
  onNew: () => void;
  onRetryOffline: () => void;
  onUpdateDb: () => void;
}) {
  const { t, lang } = useT();
  const r = props.result.report;
  const o = outcomeOf(r);
  // After an error every file is at least inconclusive: "with alerts" keeps
  // the ones an engine had something to say about.
  const flagged = r.findings.filter((f) =>
    r.status === "error" ? f.verdict === "suspicious" || f.verdict === "dangerous" || f.reasons.length > 0 : f.verdict !== "nothing_found");
  const [all, setAll] = useState(r.mode === "simple" || flagged.length === 0);
  const shown = all ? r.findings : flagged;
  const vtCode = r.error?.code.startsWith("vt_") ?? false;
  const dbBroken = r.error?.code === "clamav_database_invalid";

  return (
    <div className="stack">
      <div className="verdict glass" role="status">
        <div className={`ring ${toneOf(o)}`}><OutcomeIcon o={o} /></div>
        <b>{t(`verdict.${o}` as Key)}</b>
        <span>{t(`verdict.note.${o}` as Key)}</span>
        {r.error && (
          <p className="small mut" style={{ marginBottom: 0 }}>
            <code>{r.error.code}</code>: {r.error.message}
            {r.error.path ? <><br /><code>{r.error.path}</code></> : null}
          </p>
        )}
      </div>

      <div className="engines">
        <EngineCard name="engine.clamav" status={r.engines.clamav.status}
          hint={r.engines.clamav.scope === "executables" ? t("engine.hint.clamavExecutables")
            : r.engines.clamav.status === "off" ? t("engine.hint.clamavOff")
            : r.engines.clamav.databaseDate ? t("engine.hint.clamavDb", { date: formatDate(r.engines.clamav.databaseDate, lang) }) : r.engines.clamav.version ?? ""} />
        <EngineCard name="engine.defender" status={r.engines.defender.status} hint={t("engine.hint.defender")} />
        <EngineCard name="engine.virustotal" status={r.engines.virustotal.status} hint={t("engine.hint.virustotal")} />
      </div>

      {r.status === "error" && r.findings.length > 0 && (
        <div className="banner v-a">{t("result.partial", { n: r.findings.length })}</div>
      )}
      {r.status !== "completed" && <p className="small mut center">{t("result.canResume")}</p>}
      {r.resumedFrom && (
        <p className="small mut center">{t("result.resumed", { date: formatDate(r.resumedFrom.startedAt, lang), n: r.resumedFrom.reusedResults })}</p>
      )}

      {r.findings.length > 0 && (
        <>
          <div className="seg glass" role="group" aria-label={t("result.show")} style={{ alignSelf: "center" }}>
            <button aria-pressed={!all} onClick={() => setAll(false)}>{t("result.flagged", { n: flagged.length })}</button>
            <button aria-pressed={all} onClick={() => setAll(true)}>{t("result.all", { n: r.findings.length })}</button>
          </div>
          {shown.length === 0 && <p className="mut center small">{t("result.noneFlagged")}</p>}
          <div className="list">
            {shown.map((f) => (
              <button key={f.sha256} className="row glass" onClick={() => props.onOpen(f)}>
                <span className={`ic ${toneOf(f.verdict)}`}><OutcomeIcon o={f.verdict} /></span>
                <span className="name" title={f.path}>{fileName(f.path)}</span>
                <Pill o={f.verdict} text={vtCount(f) ?? undefined} />
                <small>{summaryLine(f, t)}</small>
              </button>
            ))}
          </div>
        </>
      )}

      {r.gaps.length > 0 && (
        <div className="gaps">
          <b>{t("result.gaps", { n: r.gaps.length })}</b>
          <ul>
            {r.gaps.map((g, i) => (
              <li key={i}>
                <code>{fileName(g.path)}</code>: {t(`gap.${g.reason}` as Key)}
                {g.detail ? <span className="mut"> ({g.detail})</span> : null}
              </li>
            ))}
          </ul>
        </div>
      )}

      <p className="small mut center">
        {props.result.savedTo ? <>{t("result.saved")} · <code>{r.id}</code></> : <>{t("result.saveFailed")}: {props.result.saveError}</>}
      </p>
      <div className="actions">
        <button className="btn" onClick={props.onNew}>{t("result.newScan")}</button>
        {vtCode && <button className="btn ghost" onClick={props.onRetryOffline}>{t("result.retryOffline")}</button>}
        {dbBroken && <button className="btn ghost" onClick={props.onUpdateDb}>{t("result.updateDb")}</button>}
      </div>
    </div>
  );
}
