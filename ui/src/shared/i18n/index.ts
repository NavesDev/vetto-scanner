import en from "./en.json";
import ptBR from "./pt-BR.json";

export type Lang = "en" | "pt-BR";
export type Key = keyof typeof en;

const tables: Record<Lang, Record<Key, string>> = { en, "pt-BR": ptBR };

export function detectLang(navigatorLang: string | undefined): Lang {
  return navigatorLang?.toLowerCase().startsWith("pt") ? "pt-BR" : "en";
}

/** Text for `key`, with `{name}` placeholders filled from `vars`. */
export function translate(lang: Lang, key: Key, vars: Record<string, string | number> = {}): string {
  const text = tables[lang][key] ?? tables.en[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in vars ? String(vars[name]) : m));
}

export const allKeys = (lang: Lang): string[] => Object.keys(tables[lang]).sort();
