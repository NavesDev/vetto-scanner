# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Vetto is a Windows file checker: a **Rust core** (`crates/vetto-core`) used by a **CLI** (`crates/vetto-cli`, binary `vetto`) and a **Tauri 2 app** (`app/src-tauri` + React/TS UI in `ui/`). What it does: [docs/specification.md](docs/specification.md). How and why: [docs/architecture.md](docs/architecture.md) (decisions D1–D13, referenced from code comments). Verdict thresholds: [docs/verdict-rules.md](docs/verdict-rules.md). Errors: [docs/error-policy.md](docs/error-policy.md).

## Fixed rules (never break)

- Never run the file being checked.
- Never upload a file to VirusTotal. Only `GET /files/{sha256}` (D6).
- Never move, delete or quarantine. Never disable Defender or add exclusions.
- A system error stops the scan (D3). Anything not listed as a gap in `error-policy.md` is a system error.
- Never say "safe". A failure or a skipped file is _Inconclusive_, never _Nothing found_.
- No empty error handling, no `unwrap_or_default()`/`.ok()` on engine results, no silent retries. Every error path has a test.
- File names and contents are untrusted: pass paths as process arguments, never build shell lines; escape them in JSON and terminal output.
- Never commit malware. Use EICAR generated at test time; Defender may remove it (`removed_during_scan`).
- Never log the VirusTotal key or the quota URL (it contains the key).

## Branch and release workflow

- Work on a feature branch (`feat/...`, `fix/...`) or on `dev`. Landing on `dev` publishes a pre-release `vX.Y.Z-dev.N` (Vetto Dev, installs side by side).
- `dev` goes to `main` only after a human approves, through a PR merged with **a merge commit** (no squash or rebase on `main`). Never push or merge to `main` without that approval.
- Every push to `main` with `feat`/`fix` ships a stable release through release-please.
- Conventional Commits (`feat:` minor, `fix:` patch, `feat!:` major). Commit subjects become release notes: write them for users. Don't edit versions by hand.
- Everything in the repo is in English. UI strings go in `ui/src/shared/i18n/en.json` and `pt-BR.json`.

## Commands

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings   # vetto-app needs ui/dist, app/src-tauri/clamav and bin/vetto.exe; CI excludes it here
cargo fmt --all --check
cargo run -p vetto-cli -- scan <path> --json
$env:VETTO_CLAMAV_DIR = "C:\path\to\clamav"   # folder with clamscan.exe (default: <exe dir>\clamav); also enables tests/clamav_real.rs
$env:VETTO_CLAMAV_DB = "C:\path\to\db"         # default: %LOCALAPPDATA%\Vetto\clamav\db
$env:VETTO_REPORTS_DIR = "C:\path\to\reports" # default: %LOCALAPPDATA%\Vetto\reports
$env:VETTO_CACHE_DIR = "C:\path\to\cache"     # default: %LOCALAPPDATA%\Vetto\cache (VirusTotal answers, 24 h)
$env:VETTO_LOGS_DIR = "C:\path\to\logs"       # default: %LOCALAPPDATA%\Vetto\logs (one JSON-lines log per scan, newest 50)
$env:VETTO_RESUME_FILE = "C:\path\resume.jsonl" # default: %LOCALAPPDATA%\Vetto\resume.jsonl (D13: the unfinished scan's journal)
cargo run -p vetto-cli -- scan --resume          # goes on with the last unfinished scan; answers reused only for unchanged SHA-256
cargo run -p vetto-cli -- scan <path> --performance light   # light | balanced (default) | fast: ClamAV processes at once
cargo run -p vetto-cli -- scan <path> --clamav executables   # all (default) | executables | off: which files ClamAV checks
$env:VT_API_KEY = "..."                         # overrides the key stored by `vetto config set-key`; never logged
$env:VETTO_KEYRING_TEST = "1"                   # lets one test write and remove a test entry in Credential Manager
$env:VETTO_VT_TEST = "1"                        # tests/virustotal_real.rs: 3 real hash lookups (EICAR hash, unknown hash, quota)
$env:VETTO_UPDATE_SIG_TEST = "C:\path"         # folder with update.json + its installer signed with the real key: update.rs checks the signature
cargo run -p vetto-cli -- update check          # exit 0 up to date, 10 update available, 2 error
```

UI (`ui/`, React + Vite) and app (`app/src-tauri`, Tauri 2):

```powershell
npm --prefix ui install
npm --prefix ui test                 # i18n key parity, "never safe" wording, formatting
npm --prefix ui run dev              # UI in a browser with sample data (no Tauri): http://localhost:5173
npm --prefix ui run build            # builds ui/dist, which the app embeds
.\ui\node_modules\.bin\tauri build --no-bundle   # app with ui/dist embedded (plain cargo build loads the dev server)
.\scripts\prepare-clamav.ps1             # once: verified ClamAV into app\src-tauri\clamav (-Zip <path> to skip the download)
.\scripts\build-installer.ps1            # UI + CLI + app -> NSIS installer, prints its SHA-256
.\scripts\build-installer.ps1 -Channel dev -Version 0.1.1-dev.1   # Vetto Dev, side by side (VETTO_CHANNEL=dev)
```

The app reads the same environment variables as the CLI. Shared wiring (locations, key, engine status) lives in `vetto-core/src/setup.rs` and `locations.rs`, never in the front ends. The UI's capability allows only core events and the open dialog.

## Architecture in short

- **Core is the source of truth** (D1). CLI and app only render `ScanReport`. No rules in React or in the CLI.
- **Gap vs SystemError** (D3) in `vetto-core/src/error.rs`, exhaustive matches.
- **Engines** (D4) behind `trait Engine`; external processes in a Job Object so cancel kills them.
- **Verdict** (D5) is deterministic; thresholds only in `verdict/rules.rs` + `docs/verdict-rules.md`, kept in sync by a test. Changing one means bumping `RULES_VERSION`.
- **Report** (D9) always written, also on error and cancel; must validate against `docs/report-schema.json`.
- **Platform** (D10): Windows specifics behind a trait for a later Linux port.

## Gotchas

- `MpCmdRun.exe` exit `2` means both "threat found" and "failed": parse stdout. Its stdout uses the OEM code page; never read paths back from it.
- Never pipe EICAR into `clamscan -`: it writes a temp file that Defender removes (and alerts on). ClamAV tests use a harmless file plus a `.hdb` test signature.
- ClamAV skips files above `--max-filesize` and calls them clean unless `--alert-exceeds-max` is set: always set it; `Heuristics.Limits.Exceeded` is a gap, not a detection.
- `LNK1104` when linking from a deeply nested checkout means the 260-character path limit: set `CARGO_TARGET_DIR` to a short folder.
- VirusTotal sends the same `429` for per-minute and daily quota; see the error policy.
- Updates (D11): installers are signed in CI with the `TAURI_SIGNING_PRIVATE_KEY` / `_PASSWORD` repository secrets; the public key is `crates/vetto-core/src/update.pub`. Replacing the key means old installs can no longer update. The installer's `VETTO_VERSION` is what `update::VERSION` reports (crate version stays `0.0.0`).
