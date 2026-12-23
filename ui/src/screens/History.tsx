import { useEffect, useState } from "react";
import { listReports, openReport } from "../api";
import type { Key } from "../shared/i18n";
import type { SavedReport } from "../types";
import { fileName, formatDate, outcomeOf, toneOf } from "../format";
import { OutcomeIcon, Pill, useT } from "../ui";

export function History(props: { onOpen: (s: SavedReport) => void }) {
  const { t, lang } = useT();
  const [data, setData] = useState<{ reports: SavedReport[]; unreadable: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listReports().then(setData, (e: unknown) => setError(String(e)));
  }, []);

  return (
    <>
      <h1>{t("history.title")}</h1>
      <p className="mut center">{t("history.subtitle")}</p>
      <div className="actions" style={{ justifyContent: "center" }}>
        <button className="btn ghost" onClick={() => {
          setError(null);
          openReport().then((s) => { if (s) props.onOpen(s); }, (e: unknown) => setError(String(e)));
        }}>{t("history.open")}</button>
      </div>
      {error && <div className="banner v-r">{t("common.error")}: {error}</div>}
      {data && data.unreadable > 0 && <div className="banner v-a">{t("history.unreadable", { n: data.unreadable })}</div>}
      {data && data.reports.length === 0 && <p className="mut center">{t("history.empty")}</p>}
      <div className="list" style={{ marginTop: 14 }}>
        {data?.reports.map((s) => {
          const o = outcomeOf(s.report);
          const where = s.report.input.map(fileName).join(", ");
          return (
            <button key={s.report.id + s.path} className="row glass" onClick={() => props.onOpen(s)}>
              <span className={`ic ${toneOf(o)}`}><OutcomeIcon o={o} /></span>
              <span className="name" title={s.report.input.join("\n")}>{where}</span>
              <Pill o={o} />
              <small>
                {formatDate(s.report.startedAt, lang)} · {t(`home.mode.${s.report.mode}` as Key)} · {t("history.files", { n: s.report.summary.files })}
                {s.report.error ? ` · ${s.report.error.message}` : ""}
              </small>
            </button>
          );
        })}
      </div>
    </>
  );
}
