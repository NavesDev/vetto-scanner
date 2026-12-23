import type { ScanReport, Verdict } from "./types";

/** What the big verdict card shows: a verdict, or the scan's error/cancel state. */
export type Outcome = Verdict | "error" | "cancelled";

export function outcomeOf(r: ScanReport): Outcome {
  if (r.status === "error") return "error";
  if (r.status === "cancelled") return "cancelled";
  // A completed report always has a verdict (schema); anything else is an error.
  return r.verdict ?? "error";
}

/** Colour class: icon and text always come with it, never colour alone. */
export function toneOf(o: Outcome): "v-r" | "v-a" | "v-g" | "v-n" {
  switch (o) {
    case "dangerous":
    case "error":
      return "v-r";
    case "suspicious":
      return "v-a";
    case "nothing_found":
      return "v-g";
    case "inconclusive":
    case "cancelled":
      return "v-n";
  }
}

export function fileName(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

export function formatSize(bytes: number | undefined, lang: string): string {
  if (bytes === undefined) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${new Intl.NumberFormat(lang, { maximumFractionDigits: i === 0 ? 0 : 1 }).format(v)} ${units[i]}`;
}

export function formatDate(iso: string | null | undefined, lang: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" }).format(d);
}

/** VirusTotal count for a finding, as "39 / 66", if VirusTotal flagged it. */
/**
 * Release notes as plain lines: markdown headings, bullets and links (from
 * release-please or the Dev notes) become text. Never rendered as HTML.
 */
export function noteLines(notes: string | null | undefined): string[] {
  return (notes ?? "")
    .split(/\r?\n/)
    .map((l) =>
      l
        .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1") // [text](url) -> text
        .replace(/\s*\(\s*[0-9a-f]{7,40}\s*\)\s*$/, "") // release-please's "(4bc20cc)" commit link
        .replace(/^\s*(#{1,6}|[-*])\s+/, "")
        .replace(/\*\*/g, "")
        .trim(),
    )
    .filter((l) => l !== "" && !/^Installer SHA-256/i.test(l));
}

/** VirusTotal's part of a file's checks: "3 / 70" when it has counts. */
export function vtCheckCount(c: { vtDetected?: number; vtTotal?: number }): string | null {
  return c.vtDetected !== undefined && c.vtTotal !== undefined ? `${c.vtDetected} / ${c.vtTotal}` : null;
}

export function vtCount(f: { reasons: { source: string; detected?: number; total?: number }[] }): string | null {
  const r = f.reasons.find((x) => x.source === "virustotal" && x.detected !== undefined && x.total !== undefined);
  return r ? `${r.detected} / ${r.total}` : null;
}
