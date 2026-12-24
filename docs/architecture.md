# Architecture

How Vetto is built and why. What it does is in [specification.md](specification.md). Decisions are numbered (D1…) and referenced from code comments; read the relevant decision before changing a subsystem.

## Overview

```
┌──────────────────────────────── user's PC (no server) ────────────────────────────────┐
│                                                                                        │
│   vetto.exe (CLI, clap)            Vetto.exe (Tauri 2 app)                             │
│        │                           Rust commands/events  ◀──▶  React + TS UI (WebView2) │
│        └──────────────┬────────────────────┘                                           │
│                       ▼                                                                │
│               vetto-core (Rust library)                                                │
│   inventory ─▶ dedup/priority ─▶ engines (parallel) ─▶ verdict ─▶ report (JSON)        │
│                                   │        │        │                                  │
│                         clamscan.exe  MpCmdRun.exe  HTTPS GET /files/{sha256}          │
│                         (bundled)     (Windows)     (user's own key) ──▶ VirusTotal    │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

## Decisions

### D1. One core, two thin front-ends

**Decision:** all rules, engines, verdicts, cache and reports live in the `vetto-core` crate. `vetto-cli` and the Tauri app only call it and render its `ScanReport`. The core knows nothing about either.

**Why:** the UI and the CLI must give the same verdict for the same input. A parity test runs both paths over the same fixtures and compares the JSON.

### D2. Rust core, Tauri 2 UI

**Decision:** Rust for the core and the CLI; Tauri 2 with React, TypeScript and WebView2 for the app (decided 2026-12-21).

| Alternative | Why not |
|---|---|
| AutoHotkey (like Clickly) | Fine for an auto clicker, weak for a CLI, parallel processes, hashing huge files and parsing PE files |
| .NET / WPF | Good on Windows, harder to port to Linux, and the UI stack would differ from Clickly's React |
| Electron | Ships a whole Chromium; Tauri reuses WebView2 |

### D3. Two kinds of problem: gap and system error

**Decision:** `vetto_core::error` defines `Gap` (the file's fault: continue and record) and `SystemError` (stop everything). Classification is an exhaustive `match` over closed enums; any error not explicitly mapped to a `Gap` becomes `SystemError::Internal`. The full list is [error-policy.md](error-policy.md).

**Enforced by:** Clippy `unwrap_used`/`expect_used` denied outside tests; no `.ok()`/`unwrap_or_default()` on engine results (review checklist); a test per error path.

### D4. Engines as separate processes, behind one trait

**Decision:** each engine implements

```rust
trait Engine {
    fn id(&self) -> EngineId;
    async fn scan(&self, batch: &[FileRef], cancel: &CancellationToken) -> Result<EngineOutput, SystemError>;
}
```

`EngineOutput` holds per-file detections and gaps. Adapters:

- **ClamAV:** bundled `clamscan.exe` with `--no-summary --alert-exceeds-max=yes --alert-encrypted=yes --max-filesize --max-scansize` (2047 MiB, the real ceiling: ClamAV 1.5 does not scan files of 2 GiB or more whatever the option says, and on Windows cannot even read the size of a file above 4 GiB, so Vetto never hands it files over the limit and records them as `too_large`), files in batches, database in `%LOCALAPPDATA%\Vetto\clamav\db`, updated only by bundled FreshClam with Vetto's own `freshclam.conf`. Exit codes 0/1/2 are mapped, never passed through. Runs as a separate process, which also keeps the GPLv2 boundary clear.
- **Defender:** `%ProgramFiles%\Windows Defender\MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`. Works without admin (spike below). Exit `2` is ambiguous: the adapter parses the threat block vs `CmdTool: Failed with hr = 0x…`.
- **VirusTotal:** see D6.

Processes are started with an argument vector (never a shell line), with a timeout, and are killed on cancel (`engines/process.rs`). Neither `clamscan.exe` nor `MpCmdRun.exe` starts child processes (MpCmdRun asks the Defender service, which Vetto must not stop), so a Windows Job Object is not needed in v1; add one if `clamd` or another engine with children is adopted.

Static analysis (file type by content, PE parsing with `goblin`, Authenticode via `WinVerifyTrust`, protector detection) is not an engine; it produces `static` reasons.

### D5. Fixed, versioned verdict rules

**Decision:** the verdict is computed by deterministic rules in `vetto_core::verdict`, with every threshold in `verdict/rules.rs` mirroring [verdict-rules.md](verdict-rules.md). Each report records `rulesVersion`. No AI, no 0–100 score.

### D6. VirusTotal by hash only, with a queue

**Decision:** the only file endpoint the client can call is `GET /api/v3/files/{sha256}` (plus `behaviour_summary` and relationships for already-flagged files, only if quota allows). There is no upload code at all; a test fails if the client builds any other request.

- **Queue:** token bucket of 4 requests/minute, ordered by the composite priority (D8). Before the scan and between batches, `GET /users/{key}/overall_quotas` (free) gives the real remaining quota, warns before it runs out and tells a per-minute `429` from a daily one.
- **Cache:** one JSON file per SHA-256 in `%LOCALAPPDATA%\Vetto\cache\vt\` (`VETTO_CACHE_DIR` overrides the parent), storing the parsed report and when it was fetched. Reused within 24 h; only found reports are kept (an unknown hash may become known). A broken entry is a miss with a warning. Plain files instead of SQLite: no C dependency, and the cache is small.
- **Retries:** exactly as in the error policy table. Every attempt goes into the report.
- **Key:** Windows Credential Manager (`keyring` crate) for the app and the CLI; `VT_API_KEY` overrides in the CLI. Never in a log, an argument or a report. The quota URL contains the key and is never logged.
- **Missing fields** in a response are "no information", never an error and never a signal.
- **Implemented** in `engines/virustotal/` (blocking `ureq` with rustls, redirects off, 30 s timeout; the queue gets a `Clock` so its waits are tested instantly). The quota call runs first: it catches a bad key before any lookup and caps lookups at the remaining daily quota. The fixture `tests/fixtures/virustotal/onlinefix64.json` is synthetic, shaped like a real response with the briefing case's numbers; replace it with a recorded one once a key is available. The key is stored by `vetto config set-key` in Credential Manager (`platform::credentials`, service `Vetto`); `VT_API_KEY` overrides it. Still to do: `behaviour_summary`.

### D7. Concurrency and cancellation

**Now:** `scan::run` uses OS threads: VirusTotal lookups on one thread, ClamAV on the caller's with Defender on its own thread next to it; one stop flag carries both Ctrl+C and the first system error. A **performance preset** (`scan::Performance`, chosen in Settings or with `vetto scan --performance`) decides how much of the computer a scan uses:

| Preset | ClamAV processes | Defender |
|---|---|---|
| Light | 1 | after ClamAV |
| Balanced (default) | a quarter of the logical processors, 1–3 | alongside ClamAV |
| Fast | half of the logical processors, 1–6 | alongside ClamAV |

Each clamscan process loads the database (~20 s, ~1 GB of RAM). ClamAV files are sorted largest first and cut into batches of at most 4 GiB that the processes take from one queue; each batch's time limit is 10 min plus 1 s per 4 MiB, and Defender's per-file limit grows the same way. Measured on a hard disk with a 114 GB game: ClamAV reads ~8 MB/s per process and gives up on each file after 120 s (`MaxScanTime`), so it was the bottleneck, not the disk (hashing ~75 MB/s) or Defender (~0.3 s per file). The whole folder took 2 h 36 min with one process and 73 min with Balanced (3 processes): hashing 15 min, ClamAV 58 min, Defender and VirusTotal running alongside. With `--clamav executables` the same folder took 18 min: hashing 14 min (the disk's read speed is now the limit), ClamAV 4 min on 41 files, Defender 35 s, the same four suspicious files and 1 file not fully checked instead of 36. A batch never holds more than a process's share of the bytes, so a small set of executables still keeps every process busy.

**ClamAV scope** (`report::ClamavScope`, Settings or `vetto scan --clamav`): `all` (default), `executables` (executables, scripts and archives) or `off`. Files left out never reach `clamscan`, and with nothing to check ClamAV does not start at all. The verdict gets `None` for ClamAV on those files, so Defender decides them (verdict rules `0.4.0`).

**Scan log (observability):** every scan writes `logs\<timestamp>-<id>.log` next to the reports (`VETTO_LOGS_DIR`, newest 50 kept), one JSON object per line with `ms` since the start: `scan_start` (preset, threads, workers), `inventory` and `signatures` (duration, files, bytes), one `process` per engine or tool run (program, duration, time limit, exit code, the start of stderr, or how it failed), `clamav_batch` (files, bytes, duration, gaps), `defender_slow_file` (over 5 s), `engine_done` per engine and `scan_end` (status, verdict, error). It never holds the VirusTotal key or any URL. A log that cannot be written is a warning, never a reason to stop the scan. The report also carries each engine's `durationMs`. Before the engines, `platform::signature` checks Authenticode for executables and scripts in batches of 500 through `Get-AuthenticodeSignature` (paths as JSON on stdin, ~0.7 s per batch, catalog-signed Windows files count as valid; `UnknownError` is `unknown`, never "broken"). Protectors are found by PE section names (`.vmp0`, `.themida`, `.winlice`, `.enigma1`) in the first 4 KiB. **Target:** **Decision:** `tokio` runtime. The pipeline is a set of stages connected by bounded channels; ClamAV and Defender run in parallel on local files while the VirusTotal queue drains. A single `CancellationToken` reaches every stage; the first `SystemError` cancels it. Progress events (`ScanEvent`) go to the UI as Tauri events and to stderr in the CLI.

### D8. Inventory, dedup and priority

**Decision:** walk with `walkdir` using `\\?\` long paths; detect type by magic bytes (`infer` + PE check); hash with SHA-256 in streaming 1 MiB chunks; group paths by hash. Priority: invalid or missing signature → system DLL name out of place → Steam DLLs → other executables and scripts → large data files.

### D9. Reports

**Decision:** one JSON file per scan in `%LOCALAPPDATA%\Vetto\reports\`, written atomically (`.tmp` + rename), always (completed, error, cancelled), no expiry. Schema in [report-schema.json](report-schema.json), validated in tests. The UI's history and `vetto report` read the same files.

### D10. Platform layer

**Decision:** everything Windows-specific goes through `vetto_core::platform::Platform`: Defender adapter, Authenticode check, credential storage, app-data folders, long-path handling. v1 ships only `WindowsPlatform`; a `LinuxPlatform` can be added without touching rules or engines.

### D11. Installer, channels and updates

**Decision:** Tauri's **NSIS bundler in `currentUser` mode** (per-user, no admin), bundling ClamAV and `vetto.exe`. This replaces Clickly's custom AHK installer (D11 there): Tauri already gives per-user install, an uninstall entry, and an updater.

| | Stable | Dev |
|---|---|---|
| Branch | `main`, push with `feat`/`fix` | every push to `dev` |
| Published as | release `vX.Y.Z`, latest | pre-release `vX.Y.Z-dev.N`, newest 5 kept |
| Tauri identifier | `io.github.navesdev.vetto` | `io.github.navesdev.vetto.dev` |
| Product name | Vetto | Vetto Dev |
| Data folder | `%LOCALAPPDATA%\Vetto` | `%LOCALAPPDATA%\Vetto Dev` |

- **Updates are manual** (unlike Clickly): "Check for updates" / `vetto update check`; install only after confirmation. Each release also lists the installer's SHA-256.
- **Now (2026-12-23):** `vetto-core/src/update.rs`, shared by the CLI and the app, instead of the Tauri updater plugin (the CLI needs the same path). Each channel publishes one `update.json` (version, installer address, SHA-256, signature): stable at `releases/latest/download/update.json`, Dev on a fixed pre-release `dev-channel` that every dev build overwrites. CI signs the installer with `tauri signer sign` (minisign) using `TAURI_SIGNING_PRIVATE_KEY` and its password from the repository secrets; the public key is `vetto-core/src/update.pub`. The client downloads only from this project's releases, checks SHA-256 and signature while streaming, deletes the file on any mismatch (`update_rejected`), then starts the installer with `/P /UPDATE /R` (passive, keep data, reopen) and exits. `VETTO_VERSION` (set by `build-installer.ps1 -Version`) is the version the build reports and compares. Installer names have no spaces so the address in `update.json` matches the asset GitHub serves. Builds from before dev.7 have no updater and must be installed by hand once.
- **Promotion:** PR `dev → main`, merge commit only, after human approval. release-please on `main` bumps versions and writes `CHANGELOG.md`. Same process as Clickly D12, with `dev` instead of `test`.

**Now (2026-12-21):** `scripts/prepare-clamav.ps1` checks the official ClamAV ZIP's SHA-256 and copies the 70.9 MB scanning set into `app/src-tauri/clamav` (not committed). `scripts/build-installer.ps1` builds the UI, the CLI and the app, and Tauri bundles `vetto-app.exe`, `vetto.exe` and `clamav\` into one 17 MB installer. The CLI sits next to the app, so both find the same `clamav\`.

- **Install folder = data folder.** Tauri's per-user default is `%LOCALAPPDATA%\Vetto`, the same folder as reports, cache and the ClamAV database. The uninstaller removes only the files it installed, so data survives an uninstall and an update. Ticking "Delete the application data" (`/DELETEAPPDATA`) also removes reports, cache and the database, through `app/src-tauri/installer-hooks.nsh`. Tested: silent install, uninstall keeps `clamav\db`, uninstall with `/DELETEAPPDATA` leaves nothing, uninstall entry and Start menu shortcut removed.
- **No database in the installer.** On first start the home screen says the ClamAV database is missing and offers to download it (FreshClam, ~110 MB). Scans stop with an error until then (D3).
- **Dev channel.** `build-installer.ps1 -Channel dev -Version X.Y.Z-dev.N` builds with `VETTO_CHANNEL=dev` (data in `%LOCALAPPDATA%\Vetto Dev`, `locations::APP_FOLDER`) and `tauri.dev.conf.json` (product "Vetto Dev", identifier `io.github.navesdev.vetto.dev`). Tested locally: both channels install side by side with separate folders and uninstall entries. Both share the VirusTotal key in Credential Manager.
- **Workflows** (`.github/workflows`, not yet run on GitHub): `ci.yml` (core and CLI, UI, app and installer), `release.yml` (release-please on `main`, then the installer and its SHA-256 on the release), `dev-release.yml` (pre-release `vX.Y.Z-dev.N` on every push to `dev`, newest 5 kept). The shared steps are in `.github/actions/build-installer`.
- **Not yet:** the updater, PATH for `vetto` (spec §8 item 6) and code signing. The installer is unsigned, so SmartScreen and Smart App Control may warn.

### D12. Language and UI structure

**Decision:** code, comments, commits and docs in English; UI in English and Brazilian Portuguese. The UI follows Clickly's D10: by feature (`ui/src/features/<name>/` with `index.ts`, `components/`, `hooks/`, `__tests__/`), `shared/` never imports features, components never call the bridge directly, and a mock core lets the UI run in a browser and in tests.

**Approved look (2026-12-21): variation A3 "Frosted"** in [mockup/index.html](mockup/index.html). Milky glass panels (`backdrop-filter: blur(40px)`, panel colour at ~72% opacity) over a soft pastel gradient, light and dark; centred layout with a segmented pill navigation at the top; the verdict shown as a large icon inside concentric rings with the colour only on the icon; Poppins, warm neutrals and `#2f6fd6`. The other variations stay in the mockup for reference only.

### D13. Resuming a scan that stopped

**Context:** a big folder takes from 20 minutes to more than an hour. A power cut, a crash, a system error or Ctrl+C used to lose everything already checked.

**Decision:** while a scan runs, `vetto-core/src/resume.rs` appends every ClamAV and Defender answer to one journal (`%LOCALAPPDATA%\Vetto\resume.jsonl`, JSON lines), keyed by the file's **SHA-256**, never by its path. The first line holds the scan's settings, so a resumed scan runs the same way. Lines are flushed one by one and pushed to the disk at least every 2 s; a line cut short by a power cut is dropped. A scan that finishes deletes the journal; one that stops for any reason keeps it.

Resuming ("Resume" on the home screen, `vetto scan --resume`) **reads and hashes every file again**: this is the check of what was done. An answer is reused only for a file with the same SHA-256; ClamAV's only if it was made with the same database. Everything else goes through the engines as usual; VirusTotal answers come back from its own 24-hour cache. The verdict is worked out again from all the answers. The report says `resumedFrom` (the first scan and how many answers were reused).

- Only the last unfinished scan is kept; a new scan replaces it. It is offered for 3 days, after which Defender's definitions have moved on.
- The journal is a convenience like the scan log: if it cannot be written the scan goes on with a warning, and it never changes a verdict. A journal that cannot be read is `resume_unreadable` (nothing is resumed; it can be discarded).
- Hashing again costs time (about 14 minutes for 122 GB on a hard disk), but a file can change without its size or date changing, and an answer for other contents would be a wrong result.

## Folder structure

```
crates/
  vetto-core/
    src/
      lib.rs
      error.rs          D3: Gap, SystemError, classification
      report.rs         D9: ScanReport and friends (serde), mirrors report-schema.json
      verdict/          D5: rules.rs (constants), labels.rs (categories, groups), mod.rs
      inventory/        D8: walk, file type, hash, dedup, priority
      engines/          D4: mod.rs (trait), clamav.rs, defender.rs, virustotal/ (client, queue, cache)
      analysis/         static signals: extension, PE, signature, protectors
      archive/          extraction with limits
      platform/         D10: mod.rs (trait), windows.rs
      pipeline.rs       D7: stages, cancellation, events
  vetto-cli/            binary `vetto`
app/
  src-tauri/            Tauri 2 shell (commands, events, updater)
ui/                     React + TS + Vite (D12)
docs/
  architecture.md  specification.md  verdict-rules.md  error-policy.md  report-schema.json
  mockup/               navigable mockup, approved before UI code
tests/
  fixtures/virustotal/  recorded API responses (never malware binaries)
build/                  scripts for bundling ClamAV and release notes
.github/workflows/      ci.yml, dev-release.yml, release.yml, promote-notes.yml
```

## Spike results

### Defender without admin (2026-12-21)

Run on Windows 11 Pro, non-elevated PowerShell:

| Case | Exit | Output |
|---|---|---|
| Benign file | `0` | `… found no threats.` |
| EICAR test file | `2` | `found 1 threats.` + `LIST OF DETECTED THREATS` block with `Threat : Virus:DOS/EICAR_Test_File` |
| Missing file | `2` | `CmdTool: Failed with hr = 0x80070002` |
| Folder with accents and spaces | `0` | Works; **stdout prints the path in the OEM code page** (`ação` → `a��o`) |

Conclusions:
- `MpCmdRun` scans without admin; no elevation needed for v1 (to recheck on Windows 10).
- Exit `2` means both "threat" and "failure": parse the output, as the briefing warned.
- Never take paths from Defender's stdout; map results back to the path Vetto passed. Decode stdout with the OEM code page.
- `-DisableRemediation` left the file in place, but **real-time protection removed EICAR shortly after** (the file was gone when cleanup ran). Tests that use EICAR must expect `removed_during_scan`, and EICAR must be generated at test time, never committed.

Follow-up measurements for the adapter (`engines/defender.rs`, real-binary test in `tests/defender_real.rs`):

| Case | Exit | Output |
|---|---|---|
| One file | `0` | **~85 ms per call**, so Vetto calls MpCmdRun once per file and never reads paths back from its output |
| File the user cannot read (deny ACL) | `0` | `found no threats`: Defender scans as a service and reads it anyway |
| Path over 260 characters, plain or `\\?\` | `0` | Works both ways |
| File missing in an existing folder | `2` | `hr = 0x80070002` |
| File in a missing folder | `2` | `hr = 0x80508023` |
| Invalid command line | `2` | `hr = 0x80070667` + `Invalid command line argument` (a Vetto bug: `internal`) |

Any other `hr` is `defender_unavailable`. The real-binary test covers only clean and missing files: a detection would need EICAR, which alerts the user. Detections are tested with recorded output.

### Portable ClamAV (2026-12-21)

ClamAV 1.5.5, `clamav-1.5.5.win.x64.zip` from the Cisco-Talos GitHub release, checked against the published SHA-256.

**Size.** The ZIP is 225.8 MB, almost all debug symbols (`.pdb`, 466 MB unpacked) and link libraries (`.lib`, 292 MB). Vetto bundles only what scanning and updating need, **70.9 MB**:

```
clamscan.exe  freshclam.exe  libclamav.dll  libfreshclam.dll  libclamunrar.dll  libclamunrar_iface.dll
libclammspack.dll  libcrypto-3-x64.dll  libssl-3-x64.dll  libcurl.dll  libxml2.dll  pcre2-8.dll
nghttp2.dll  libbz2.dll  json-c.dll  pthreadVC3.dll  msvcp140*.dll  vcruntime140*.dll  concrt140.dll
certs\  COPYING\  COPYING.txt
```

**Database.** FreshClam with Vetto's own config (`DatabaseDirectory`, `DatabaseMirror database.clamav.net`) downloaded `main.cvd` 84.9 MB, `daily.cvd` 22.4 MB and `bytecode.cvd` 0.3 MB (~108 MB) in 20 s. It is downloaded on first run, not shipped in the installer. `vetto engines update` writes that config next to the database folder (paths quoted, so spaces and accents work) and runs FreshClam; the database date in reports comes from the `daily` CVD header (its Unix build time), not from `clamscan --version`, whose date is local time without a zone.

**Not Authenticode-signed.** `clamscan.exe` and the DLLs carry no Windows signature, so Smart App Control can block them like an unsigned Vetto. Integrity at build time comes from the release's SHA-256 (and its `.sig`).

**Behaviour the adapter relies on** (`engines/clamav.rs`, tested against the real binary in `tests/clamav_real.rs`):

| Case | Exit | Output |
|---|---|---|
| Clean | `0` | `<path>: OK` |
| Detection | `1` | `<path>: <label> FOUND` |
| Over `--max-filesize` with `--alert-exceeds-max` | `2` | `<path>: Heuristics.Limits.Exceeded.MaxFileSize FOUND` **and** `<path>: Virus(es) detected ERROR` |
| No read permission | `2` | stderr `WARNING: Can't open file <path>: Permission denied` |
| File gone | `2` | stderr `<path>: No such file or directory` + `WARNING: <path>: Can't access file` |
| Database missing | `2` | stderr `LibClamAV Error: cl_load: …` + `ERROR: Can't get file status` |

- Output is UTF-8 with CRLF; paths are echoed exactly as passed, including `\\?\` verbatim paths (used from 240 characters).
- Loading the official database takes **~20 s per call**, so files go in batches (command line under 24 000 characters). `clamd` would avoid the reload; measure on a large folder before deciding.
- Reading from stdin (`clamscan -`) writes a temporary file under `%TEMP%`; with EICAR, Defender removed it and ClamAV reported "Can't open file". Tests never use EICAR with ClamAV: a harmless file is detected through a test signature (`.hdb`) written at run time.
- Real-binary tests run when `VETTO_CLAMAV_DIR` points at a folder with `clamscan.exe`; otherwise they are skipped with a note. CI does not have ClamAV yet.

### Still to run

1. Parallel `clamscan` batches vs `clamd` on a large folder (the presets above are the first step; `clamd` would load the database once).
2. VirusTotal against the real API with a key: 67 hashes at 4/min, `overall_quotas` field names, a real persistent `429` (queue and retries are tested against a fake API and a mock HTTP server).
3. Tauri NSIS `currentUser` + signed updater + two channels side by side.
4. Paths longer than 260 characters through every engine.
5. Defender without admin on Windows 10.

## Risks

| Risk | Mitigation |
|---|---|
| Smart App Control blocks the unsigned installer | Document it; publish SHA-256; consider a code signing certificate later |
| Defender needs admin on some setups | Detect `defender_unavailable`; elevate only that step if a future spike demands it |
| VirusTotal quota (500/day) does not cover big folders | Priority, cache, visible `quota_exhausted` gaps |
| ClamAV is slow on huge files | Executables first; limits become gaps |
| Free key lacks some fields | Missing field = no information |
| A crack also carries malware | Crack is never a green signal (verdict-rules) |
| Real-time protection removes a file mid-scan | `removed_during_scan` is a result, not a failure |
