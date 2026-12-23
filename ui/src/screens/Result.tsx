import type { Key } from "../shared/i18n";
import type { Finding, ScanResult } from "../types";
import { fileName, formatDate, outcomeOf, toneOf, vtCount } from "../format";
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

function summaryLine(f: Finding, t: ReturnType<typeof useT>["t"]): string {
  const r = f.reasons.find((x) => x.source !== "virustotal" || x.detected !== undefined) ?? f.reasons[0];
  if (!r) return "";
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
  const flagged = r.findings.filter((f) => f.verdict !== "nothing_found");
  const shown = r.mode === "simple" ? r.findings : flagged;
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

      {shown.length > 0 && (
        <>
          <h2>{r.mode === "simple" ? t("result.all", { n: shown.length }) : t("result.flagged", { n: shown.length })}</h2>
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
