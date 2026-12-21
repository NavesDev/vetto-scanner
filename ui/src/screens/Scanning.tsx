import type { Stage } from "../types";
import { useT } from "../ui";

const ORDER = ["inventory", "signatures", "clamav", "defender", "verdict"] as const;

export function Scanning(props: { inputs: string[]; stages: Stage[]; cancelling: boolean; onCancel: () => void }) {
  const { t } = useT();
  const seen = new Set(props.stages.map((s) => s.stage));
  const current = [...ORDER].reverse().find((s) => seen.has(s));
  const vt = props.stages.find((s) => s.stage === "virus_total");
  const last = [...props.stages].reverse().find((s) => s.stage !== "warning" && s.stage !== "virus_total");
  const warnings = props.stages.filter((s): s is Extract<Stage, { stage: "warning" }> => s.stage === "warning");

  return (
    <>
      <h1>{t("scan.title")}</h1>
      <p className="mut center small"><code>{props.inputs.join(" · ")}</code></p>
      <div className="steps">
        {ORDER.map((s) => (
          <span key={s} className={s === current ? "on" : seen.has(s) ? "done" : ""}>{t(`stage.${s}`)}</span>
        ))}
        {vt && <span className="on">{t("stage.virus_total")}</span>}
      </div>
      <div className="prog" role="progressbar" aria-label={t("scan.title")}><i /></div>
      <p className="small mut center">
        {last && "files" in last ? `${t(`stage.${last.stage}`)}: ${t("stage.count.files", { n: last.files })}` : null}
        {vt && "hashes" in vt ? ` · ${t("stage.virus_total")}: ${t("stage.count.hashes", { n: vt.hashes })}` : null}
      </p>
      {warnings.map((w, i) => (
        <p key={i} className="small mut center">{w.message}</p>
      ))}
      <div className="actions" style={{ marginTop: 18 }}>
        <button className="btn ghost" onClick={props.onCancel} disabled={props.cancelling}>
          {props.cancelling ? t("scan.cancelling") : t("scan.cancel")}
        </button>
      </div>
    </>
  );
}
