# Specification

What Vetto does. How and why it is built that way is in [architecture.md](architecture.md); the verdict thresholds are in [verdict-rules.md](verdict-rules.md); errors in [error-policy.md](error-policy.md).

## 1. Product

### Problem

Windows mixes different warnings. SmartScreen warns by reputation and signature; Defender flags detections, including crack tools. People end up either ignoring every warning or blocking files only because they are unsigned. A single extra antivirus does not solve it: in the case that started the project, ClamAV said "OK" to three crack DLLs that VirusTotal flagged with 39, 22 and 6 detections.

### Goal

Combine several engines and **explain why** a file was flagged, instead of a bare block or a bare "clean".

### Principles

1. **Never say "safe".** Say what was found, what could not be verified, and how much to trust it.
2. **Never run, upload, move or delete** the file being checked.
3. **No error becomes a result.** A system failure stops the scan and is shown as an error.
4. **Gaps are visible.** A skipped file, a missing engine or an exhausted quota never becomes _Nothing found_.
5. **Explain, don't score.** Every reason names its source, what it saw, and when.

### Users

- People checking downloads: ROMs, fan translations, patches, game folders, cracked or modded software.
- Agents and scripts calling the CLI with `--json` and reading the exit code.

### Scope of v1

- Windows 10 and 11, x64. Everything Windows-specific (Defender, signatures, paths, credential storage) sits behind an interface so a Linux port is possible later.
- No server. All checks run on the user's PC with the user's own VirusTotal key.
- Open source, MIT.

### Out of scope for v1

Uploading files to VirusTotal; real-time protection; quarantine or removal; scheduled scans; Linux and macOS builds; paid VirusTotal features.

## 2. Modes

| | Simple | Composite |
|---|---|---|
| For | ROM, fan translation, patch, suspicious file | Game or program folder with many executables and DLLs |
| Input | One or a few files, or one archive | One folder |
| Local engines | ClamAV and Defender on everything | ClamAV and Defender; executables first, large data files later |

ClamAV's files can be narrowed in Settings or with `vetto scan --clamav all|executables|off` (default `all`). `executables` keeps ClamAV on executables, scripts and archives; `off` leaves only Defender (and VirusTotal). Defender always checks every file, and the report records the setting (`engines.clamav.scope`).
| VirusTotal | Hash of the file and of executables inside archives | Hash of executables, in priority order |
| Extra analysis | Real type vs extension; hidden executable; double extension | Signature, system DLL name out of place, Steam emulator, scripts, installers |
| Result | One verdict and its reasons | Folder verdict and per-file list |

`--mode auto` (default): a folder → composite; files or an archive → simple. The UI shows the detected mode and lets the user switch.

### Composite flow

1. **Inventory**: list everything; detect executables by content (PE/MZ, scripts, installers), not by extension.
2. **Group by hash**: a repeated file is scanned once and reported for every path.
3. **Prioritise**: no valid signature first, then system DLL names out of place, then Steam DLLs, then other executables, then large data files.
4. **Verify**: engines run in parallel; partial results are streamed to the UI and stderr.
5. **Explain**: combine signals, give the verdict, list what was left out.

### Archives

Opened in a temporary folder under `%LOCALAPPDATA%\Vetto\work\` with limits on total size, file count and depth; entries with `..` or absolute paths are refused. Password-protected → gap, _Inconclusive_. v1 formats: ZIP, 7z, RAR (read-only), TAR/GZ. Anything else is scanned as a single file.

## 3. Output

### Verdicts

_Nothing found_, _Suspicious_, _Dangerous_, _Inconclusive_, plus _Error_ (no verdict). Definitions, precedence and thresholds: [verdict-rules.md](verdict-rules.md).

### Engine status

ClamAV, Defender and VirusTotal each report one status:

| Status | Meaning |
|---|---|
| `completed` | Ran on every file it was required for |
| `partial` | Ran, but some files are gaps for this engine (listed) |
| `not_configured` | VirusTotal only: no key. The UI warns that coverage is lower |
| `offline` | VirusTotal only: `--offline` was given |
| `quota_exhausted` | VirusTotal only: persistent `429`; remaining files are gaps |
| `failed` | System error from this engine; the scan has `status: "error"` |
| `off` | ClamAV only: turned off in the settings (`--clamav off`) |
| `cancelled` | The user cancelled |

### Report

Every scan writes a JSON file to `%LOCALAPPDATA%\Vetto\reports\<timestamp>-<id>.json`, including scans that end in error or are cancelled. Reports are kept with no expiry. The schema is [report-schema.json](report-schema.json) (`schemaVersion: 1`). The UI shows the simple verdict; the report keeps every gap and failure with file, reason and severity. Every file is listed with what each engine said about it (`findings[].checks`: ClamAV, Defender, VirusTotal and its count), and the UI can show all files, not only the flagged ones. A scan that stops on a system error still has no verdict, but its report lists what the engines had already checked; those files are never _Nothing found_.

A scan that stops before the end (power cut, crash, error, cancel) can be resumed for 3 days: every file is read again, and engine answers are reused only for files whose SHA-256 has not changed (architecture D13). A new scan replaces the unfinished one.

File names and contents are untrusted data: they are JSON-escaped in the report and control characters are escaped in the terminal, so they cannot inject commands into an agent or a shell.

## 4. CLI

```text
vetto scan <path>... [--mode auto|simple|composite] [--json] [--offline]
vetto scan --resume                  # goes on with the last scan that did not finish (D13)
vetto report list [--json]
vetto report show <id | file.json> [--json]
vetto report latest [--json]
vetto engines status [--json]
vetto engines update                 # runs FreshClam
vetto update check
vetto update install                 # asks for confirmation; --yes for scripts
vetto config set-key                 # reads the key without echo; refuses when no terminal
vetto config clear-key
```

- Exit codes: `0` nothing found, `10` suspicious, `20` dangerous, `30` inconclusive, `2` error. Proposal: `130` cancelled (Ctrl+C). `report show` and `report latest` exit with the saved report's code; `report list` exits `0`. `engines status` exits `0` when ClamAV (with its database) and Defender are ready, `2` otherwise.
- With `--json`, stdout has only JSON; progress and logs go to stderr.
- Never prompts when stdin is not a terminal; a command that would need input fails with exit `2` and a message.
- The VirusTotal key comes from Windows Credential Manager or `VT_API_KEY`; never from an argument, never written to a log.

## 5. Desktop app

Look approved on 2026-12-21: variation **A3 "Frosted"** of the [mockup](mockup/index.html) (see architecture D12).

| Screen | Content |
|---|---|
| Home | Drop a file or folder; detected mode, easy to switch |
| Scanning | Current step, partial results, cancel |
| Result (simple) | Verdict card, reasons, engine status |
| Result (composite) | Folder verdict, per-file list sorted by severity, gaps |
| File detail | Reasons per engine, `detected/total`, label groups, signature |
| History | Saved reports; open a report file from any folder (another computer's, for example) |
| Settings | VirusTotal key, engines (ClamAV database date, update), updates, theme, language |
| Hard states | No key, no internet, quota exhausted, inconclusive, engine missing, error |

- English and Brazilian Portuguese.
- A verdict is never shown by colour alone: always icon and text.
- Updates are manual: "Check for updates" in Settings; installing needs a confirmation. No check on start-up unless the user turns it on.

## 6. Distribution

- Per-user installer, no admin, ClamAV bundled.
- Two channels installed side by side: **Vetto** (`main`, releases `vX.Y.Z`) and **Vetto Dev** (`dev`, pre-releases `vX.Y.Z-dev.N`, newest 5 kept).
- Every release lists the installer's SHA-256. Updates are verified with a minisign signature (made in CI with the project's key) and SHA-256 before the installer starts; a mismatch deletes the download. `vetto update check` exits `0` when up to date, `10` when an update exists, `2` on error.

## 7. Done when

- UI and CLI give the same verdict for the same input.
- Without internet or without a key, the local scan finishes and shows the gap.
- A skipped file, a missing engine and an exhausted quota never become _Nothing found_.
- No file is uploaded to VirusTotal on any code path.
- Cancelling ends the engine processes.
- Paths with spaces, accents and more than 260 characters work.
- Every VirusTotal response in the error policy has a test against a mock server.
- Every simulated engine, disk and API failure stops the scan and writes a report with `status: "error"`.
- Install, update and uninstall tested on clean Windows 10 and 11, on both channels.

## 8. Open questions and interpretations to confirm

1. **Dangerous threshold** (open in the briefing): provisional values in [verdict-rules.md](verdict-rules.md#thresholds-provisional-open-question-1).
2. **Unknown hash → Inconclusive.** Read from the briefing's example; confirm that a file VirusTotal never saw makes the verdict _Inconclusive_ even when local engines found nothing.
3. **No key / `--offline` is an engine status, not a per-file gap**, so a scan with only local engines can end in _Nothing found_ with a coverage warning. Confirm.
4. **System DLL name out of place + unsigned → Suspicious.** Confirm.
5. **Exit `130` on cancel.** Confirm.
6. **`vetto` on the user's PATH** after install. Confirm.
7. **Code signing**: v1 ships unsigned, with the Smart App Control risk documented.
