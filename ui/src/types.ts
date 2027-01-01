// Mirrors docs/report-schema.json (schemaVersion 1) and the app's commands.
// The core decides everything; the UI only renders these values.

export type Verdict = "nothing_found" | "suspicious" | "dangerous" | "inconclusive";
export type ScanStatus = "completed" | "error" | "cancelled";
export type Mode = "simple" | "composite";
export type EngineStatus =
  | "completed" | "partial" | "not_configured" | "offline" | "quota_exhausted" | "failed" | "cancelled" | "off";
export type Signature = "valid" | "unsigned" | "invalid" | "altered" | "unknown";
export type Observation = "probable_false_positive" | "crack_behaviour" | "old_analysis";
export type ReasonSource = "clamav" | "defender" | "virustotal" | "static";
export type ReasonCategory =
  | "specific_malware" | "crack_tool" | "pua" | "packer" | "generic" | "type_mismatch" | "double_extension"
  | "hidden_executable" | "protector" | "signature_broken" | "system_dll_out_of_place" | "steam_emulator"
  | "unsigned" | "signed_known_publisher" | "sandbox_malicious" | "removed_by_defender";
export type GapReason =
  | "password_protected" | "too_large" | "archive_limits" | "unsupported_format" | "access_denied"
  | "vt_unknown" | "vt_quota_exhausted" | "vt_engine_gaps" | "removed_during_scan";
export type Severity = "low" | "medium" | "high";

export interface Reason {
  source: ReasonSource;
  category: ReasonCategory;
  label?: string;
  detected?: number;
  total?: number;
  independentGroups?: number;
  detail?: string;
  analyzedAt: string;
}

export interface Finding {
  path: string;
  otherPaths?: string[];
  sha256: string;
  size?: number;
  realType?: string;
  verdict: Verdict;
  signature: Signature;
  signer?: string;
  observations?: Observation[];
  reasons: Reason[];
  /** What each engine said about this file (core: report::Checks). Absent in older reports. */
  checks?: Checks;
}

export type Check = "clean" | "detected" | "gap" | "unknown" | "not_checked";

export interface Checks {
  clamav: Check;
  defender: Check;
  virustotal: Check;
  vtDetected?: number;
  vtTotal?: number;
}

export interface Gap {
  path: string;
  reason: GapReason;
  severity: Severity;
  engine?: "clamav" | "defender" | "virustotal" | "static";
  detail?: string;
}

export interface EngineReport {
  status: EngineStatus;
  /** ClamAV only. */
  scope?: ClamavScope;
  version?: string;
  databaseDate?: string;
}

export interface ScanReport {
  schemaVersion: 1;
  id: string;
  vettoVersion: string;
  rulesVersion: string;
  startedAt: string;
  finishedAt: string;
  status: ScanStatus;
  mode: Mode;
  input: string[];
  engines: {
    clamav: EngineReport;
    defender: EngineReport;
    virustotal: {
      status: EngineStatus;
      lookups: number;
      quota?: { dailyUsed: number; dailyAllowed: number };
      attempts: unknown[];
    };
  };
  verdict: Verdict | null;
  summary: { files: number; uniqueFiles: number; scanned: number; notScanned: number };
  findings: Finding[];
  gaps: Gap[];
  error: { code: string; message: string; engine: string | null; path: string | null } | null;
  /** D13: this scan went on from an unfinished one. */
  resumedFrom?: { id: string; startedAt: string; reusedResults: number };
}

export type Stage =
  | { stage: "inventory" }
  | { stage: "signatures"; files: number }
  | { stage: "clamav"; files: number }
  | { stage: "defender"; files: number }
  | { stage: "progress"; engine: "clamav" | "defender"; done: number; total: number }
  | { stage: "virus_total"; hashes: number }
  | { stage: "warning"; message: string }
  | { stage: "verdict" };

export interface ScanResult {
  report: ScanReport;
  savedTo: string | null;
  saveError: string | null;
}

export interface SavedReport {
  path: string;
  report: ScanReport;
}

export interface EnginesStatus {
  clamav: { clamscan: string; version: string | null; database: string; dailyVersion: number | null; databaseBuiltAt: string | null };
  defender: { mpcmdrun: string; found: boolean };
  virustotal: { keySource: "environment" | "credential_manager" | null };
}

/** How much of the computer a scan may use (core: scan::Performance). */
export type Performance = "light" | "balanced" | "fast";

/** Which files ClamAV checks (core: report::ClamavScope). Defender checks all of them. */
export type ClamavScope = "all" | "executables" | "off";

/** A newer version on this channel (core: update::Update). */
export interface UpdateInfo {
  version: string;
  url: string;
  sha256: string;
  signature: string;
  notes?: string | null;
}

/** D13: a scan that stopped before the end. */
export interface PendingScan {
  inputs: string[];
  startedAt: string;
  /** Files Defender had answered for, out of total (null before the file list was done). */
  done: number;
  total: number | null;
}

export interface UpdateStatus {
  current: string;
  devChannel: boolean;
  available: UpdateInfo | null;
}
