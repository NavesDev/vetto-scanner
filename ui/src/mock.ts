// Sample data for previewing the UI in a plain browser (no Tauri) and for tests.
// Numbers follow the briefing's case of 2026-12-21; paths are illustrative.
import type { EnginesStatus, SavedReport, ScanReport } from "./types";

const at = "2026-12-21T00:16:55Z";

export const sampleReport: ScanReport = {
  schemaVersion: 1,
  id: "7f3a9c21b0de",
  vettoVersion: "0.0.0",
  rulesVersion: "0.2.0-provisional",
  startedAt: "2026-12-21T20:00:00Z",
  finishedAt: "2026-12-21T20:17:00Z",
  status: "completed",
  mode: "composite",
  input: ["D:\\Games\\Example"],
  engines: {
    clamav: { status: "partial", version: "1.5.5", databaseDate: "2026-12-21T06:25:47Z" },
    defender: { status: "completed" },
    virustotal: { status: "quota_exhausted", lookups: 18, quota: { dailyUsed: 500, dailyAllowed: 500 }, attempts: [] },
  },
  verdict: "suspicious",
  summary: { files: 412, uniqueFiles: 390, scanned: 377, notScanned: 13 },
  findings: [
    {
      path: "D:\\Games\\Example\\OnlineFix64.dll",
      sha256: "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f",
      size: 1234567,
      realType: "pe32+_dll",
      verdict: "suspicious",
      signature: "unsigned",
      observations: ["crack_behaviour"],
      checks: { clamav: "clean", defender: "detected", virustotal: "detected", vtDetected: 39, vtTotal: 66 },
      reasons: [
        { source: "virustotal", category: "crack_tool", label: "trojan.crack/kepavll", detected: 39, total: 66, independentGroups: 17, analyzedAt: at },
        { source: "virustotal", category: "sandbox_malicious", detected: 1, total: 2, detail: "Zenbox", analyzedAt: at },
        { source: "static", category: "protector", detail: "protected or obfuscated code that cannot be read", analyzedAt: at },
      ],
    },
    {
      path: "D:\\Games\\Example\\winmm.dll",
      sha256: "1111111111111111111111111111111111111111111111111111111111111111",
      size: 204800,
      realType: "pe32+_dll",
      verdict: "suspicious",
      signature: "unsigned",
      reasons: [
        { source: "virustotal", category: "crack_tool", detected: 22, total: 69, independentGroups: 9, analyzedAt: at },
        { source: "static", category: "system_dll_out_of_place", detail: "a Windows system DLL name outside System32", analyzedAt: at },
      ],
    },
    {
      path: "D:\\Games\\Example\\VisualCppRedist_AIO.exe",
      sha256: "2222222222222222222222222222222222222222222222222222222222222222",
      size: 30000000,
      realType: "pe32_exe",
      verdict: "suspicious",
      signature: "valid",
      signer: "Example Publisher",
      observations: ["probable_false_positive"],
      reasons: [
        { source: "virustotal", category: "generic", detected: 1, total: 67, independentGroups: 1, analyzedAt: at },
        { source: "clamav", category: "pua", label: "PUA.Win.Packer.Upx-1", analyzedAt: at },
      ],
    },
    {
      path: "D:\\Games\\Example\\steam_api64.dll",
      sha256: "3333333333333333333333333333333333333333333333333333333333333333",
      size: 300000,
      realType: "pe32+_dll",
      verdict: "nothing_found",
      signature: "invalid",
      checks: { clamav: "clean", defender: "clean", virustotal: "clean", vtDetected: 0, vtTotal: 70 },
      reasons: [{ source: "static", category: "steam_emulator", detail: "a Steam DLL not signed by Valve (emulator)", analyzedAt: at }],
    },
    {
      path: "D:\\Games\\Example\\Game.exe",
      sha256: "4444444444444444444444444444444444444444444444444444444444444444",
      size: 98000000,
      realType: "pe32+_exe",
      verdict: "nothing_found",
      signature: "valid",
      signer: "Example Studio",
      checks: { clamav: "clean", defender: "clean", virustotal: "clean", vtDetected: 0, vtTotal: 71 },
      reasons: [],
    },
    {
      path: "D:\\Games\\Example\\Content\\Paks\\pakchunk0.pak",
      sha256: "5555555555555555555555555555555555555555555555555555555555555555",
      size: 2100000000,
      realType: "data",
      verdict: "inconclusive",
      signature: "unknown",
      checks: { clamav: "gap", defender: "clean", virustotal: "not_checked" },
      reasons: [],
    },
  ],
  gaps: [
    { path: "D:\\Games\\Example\\Content\\Paks\\pakchunk0.pak", reason: "too_large", severity: "medium", engine: "clamav", detail: "Heuristics.Limits.Exceeded.MaxFileSize" },
    { path: "D:\\Games\\Example\\Binaries\\Tool.exe", reason: "vt_quota_exhausted", severity: "medium", engine: "virustotal" },
  ],
  error: null,
};

export const sampleHistory: SavedReport[] = [
  { path: "C:\\Users\\you\\AppData\\Local\\Vetto\\reports\\20261221T200000Z-7f3a9c21b0de.json", report: sampleReport },
  {
    path: "C:\\Users\\you\\AppData\\Local\\Vetto\\reports\\20261220T180000Z-0a1b2c3d4e5f.json",
    report: {
      ...sampleReport,
      id: "0a1b2c3d4e5f",
      startedAt: "2026-12-20T18:00:00Z",
      status: "error",
      verdict: null,
      mode: "simple",
      input: ["E:\\Downloads\\patch.zip"],
      findings: [],
      gaps: [],
      error: { code: "clamav_database_invalid", message: "database folder missing", engine: "clamav", path: null },
    },
  },
];

export const sampleEngines: EnginesStatus = {
  clamav: { clamscan: "C:\\Program Files\\Vetto\\clamav\\clamscan.exe", version: "1.5.5", database: "C:\\Users\\you\\AppData\\Local\\Vetto\\clamav\\db", dailyVersion: 28218, databaseBuiltAt: "2026-12-21T06:25:47Z" },
  defender: { mpcmdrun: "C:\\Program Files\\Windows Defender\\MpCmdRun.exe", found: true },
  virustotal: { keySource: null },
};
