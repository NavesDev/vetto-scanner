// Small shared pieces: translation hook and verdict visuals.
import { createContext, useContext } from "react";
import type { ReactElement } from "react";
import { translate, type Key, type Lang } from "./shared/i18n";
import { Icon } from "./icons";
import { toneOf, type Outcome } from "./format";

export const LangContext = createContext<Lang>("en");

export function useT() {
  const lang = useContext(LangContext);
  return { lang, t: (key: Key, vars?: Record<string, string | number>) => translate(lang, key, vars) };
}

export function OutcomeIcon({ o }: { o: Outcome }): ReactElement {
  switch (o) {
    case "dangerous":
      return Icon.dangerous();
    case "suspicious":
      return Icon.suspicious();
    case "inconclusive":
    case "cancelled":
      return Icon.inconclusive();
    case "nothing_found":
      return Icon.nothing_found();
    case "error":
      return Icon.error();
  }
}

export function Pill({ o, text }: { o: Outcome; text?: string }) {
  const { t } = useT();
  return (
    <span className={`pill ${toneOf(o)}`}>
      <OutcomeIcon o={o} />
      {text ?? t(`verdict.${o}` as Key)}
    </span>
  );
}
