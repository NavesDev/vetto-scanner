import type { Key } from "../shared/i18n";
import type { Check, EngineStatus, Finding } from "../types";
import { fileName, formatDate, formatSize, vtCheckCount } from "../format";
import { Icon } from "../icons";
import { Pill, useT } from "../ui";

export function Detail(props: { finding: Finding; vtStatus: EngineStatus; onBack: () => void }) {
  const { t, lang } = useT();
  const f = props.finding;
  const vt = f.reasons.filter((r) => r.source === "virustotal");
  const local = f.reasons.filter((r) => r.source !== "virustotal");

  return (
    <div className="stack">
      <button className="icon-btn glass" onClick={props.onBack} aria-label={t("detail.back")}><Icon.back /></button>
      <h1 style={{ textAlign: "left", overflowWrap: "anywhere" }}>{fileName(f.path)}</h1>
      <Pill o={f.verdict} />
      <div className="grid2">
        <div className="card glass">
          <h3>{t("source.virustotal")}</h3>
          {vt.length === 0 && (
            <p className="mut small">
              {props.vtStatus === "completed" || props.vtStatus === "partial"
                ? t("detail.none")
                : t(`engine.status.${props.vtStatus}` as Key)}
            </p>
          )}
          {vt.map((r, i) => (
            <div key={i} className="reason">
              <b>{t(`category.${r.category}` as Key)}</b>
              {r.detected !== undefined && r.total !== undefined && <div>{t("detail.vtCount", { d: r.detected, t: r.total })}</div>}
              {r.independentGroups !== undefined && <div className="small mut">{t("detail.groups", { g: r.independentGroups })}</div>}
              {r.label && <div className="small"><code>{r.label}</code></div>}
              {r.detail && <div className="small mut">{r.detail}</div>}
              <div className="small mut">{t("detail.analysed", { date: formatDate(r.analyzedAt, lang) })}</div>
            </div>
          ))}
        </div>
        <div className="card glass">
          <h3>{t("detail.signals")}</h3>
          <dl className="kv">
            <dt>{t("detail.signature")}</dt><dd>{t(`signature.${f.signature}` as Key)}</dd>
            {f.signer && <><dt>{t("detail.signer")}</dt><dd>{f.signer}</dd></>}
            {f.realType && <><dt>{t("detail.type")}</dt><dd><code>{f.realType}</code></dd></>}
            {f.size !== undefined && <><dt>{t("detail.size")}</dt><dd>{formatSize(f.size, lang)}</dd></>}
            {local.map((r, i) => (
              <span key={i} style={{ display: "contents" }}>
                <dt>{t(`source.${r.source}` as Key)}</dt>
                <dd>{t(`category.${r.category}` as Key)}{r.label ? <> · <code>{r.label}</code></> : null}</dd>
              </span>
            ))}
          </dl>
        </div>
      </div>
      {f.checks && (
        <dl className="kv card glass">
          {(["clamav", "defender", "virustotal"] as const).map((e) => {
            const c: Check = f.checks![e];
            const count = e === "virustotal" && (c === "clean" || c === "detected") ? vtCheckCount(f.checks!) : null;
            return (
              <span key={e} style={{ display: "contents" }}>
                <dt>{t(`engine.${e}` as Key)}</dt>
                <dd>{t(`check.${c}` as Key)}{count ? ` · ${t("detail.vtCount", { d: f.checks!.vtDetected!, t: f.checks!.vtTotal! })}` : ""}</dd>
              </span>
            );
          })}
        </dl>
      )}
      {(f.observations ?? []).map((o) => (
        <div key={o} className={`banner ${o === "probable_false_positive" ? "v-n" : "v-a"}`}>
          <Icon.suspicious />
          <span>{t(`observation.${o}` as Key)}</span>
        </div>
      ))}
      <dl className="kv card glass">
        <dt>SHA-256</dt><dd><code>{f.sha256}</code></dd>
        <dt>{t("detail.sameFile")}</dt><dd><code>{[f.path, ...(f.otherPaths ?? [])].join("\n")}</code></dd>
      </dl>
    </div>
  );
}
