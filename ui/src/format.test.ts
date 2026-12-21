import { describe, expect, it } from "vitest";
import { fileName, formatSize, outcomeOf, toneOf, vtCount } from "./format";
import { allKeys, translate } from "./shared/i18n";
import { sampleReport } from "./mock";

describe("format", () => {
  it("takes the file name from Windows and long paths", () => {
    expect(fileName("C:\\Games\\Example\\OnlineFix64.dll")).toBe("OnlineFix64.dll");
    expect(fileName("\\\\server\\share\\a b.txt")).toBe("a b.txt");
  });

  it("formats sizes", () => {
    expect(formatSize(512, "en")).toBe("512 B");
    expect(formatSize(1536, "en")).toBe("1.5 KB");
  });

  it("never shows a verdict for an error or a cancel", () => {
    expect(outcomeOf({ ...sampleReport, status: "error", verdict: null })).toBe("error");
    expect(outcomeOf({ ...sampleReport, status: "cancelled", verdict: null })).toBe("cancelled");
    expect(toneOf("nothing_found")).toBe("v-g");
    expect(toneOf("error")).toBe("v-r");
  });

  it("reads the VirusTotal count", () => {
    expect(vtCount(sampleReport.findings[0])).toBe("39 / 66");
  });
});

describe("i18n", () => {
  it("has the same keys in English and Portuguese", () => {
    expect(allKeys("pt-BR")).toEqual(allKeys("en"));
  });

  it("fills placeholders", () => {
    expect(translate("pt-BR", "detail.vtCount", { d: 39, t: 66 })).toBe("39 de 66 motores");
  });

  it("never says safe", () => {
    for (const lang of ["en", "pt-BR"] as const) {
      for (const key of allKeys(lang)) {
        const text = translate(lang, key as never).toLowerCase();
        expect(text, key).not.toMatch(/\bsafe\b|\bseguro\b|\bclean\b|\blimpo\b/);
      }
    }
  });
});
