<div align="center">

<img src="docs/images/logo.svg" width="96" height="96" alt="Vetto logo">

# Vetto

**An open-source file checker for Windows that explains _why_ a file was flagged.**<br>
ClamAV, Microsoft Defender and VirusTotal in one verdict, with the reasons behind it and what could not be checked.

[![License: MIT](https://img.shields.io/badge/license-MIT-2f6fd6)](LICENSE)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-2f6fd6)
![Rust and Tauri 2](https://img.shields.io/badge/Rust-Tauri%202-2f6fd6)

[**Download**](https://github.com/NavesDev/vetto-scanner/releases/latest) ·
[Features](#features) ·
[Verdicts](#verdicts) ·
[Command line](#command-line) ·
[Development](#development)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/result-dark.png">
  <img src="docs/images/result-light.png" width="720" alt="Result of a game folder scan: a Suspicious verdict, the status of ClamAV, Defender and VirusTotal, and the list of flagged files">
</picture>

</div>

> [!IMPORTANT]
> **Vetto never says "safe".** It says what it found, what it could not verify, and why.

Windows mixes different warnings: an unsigned file, a crack tool and a password stealer can all look equally scary. People end up ignoring every warning, or blocking files only because they are unsigned. Vetto tells these cases apart.

## Features

### Checks
- **Three engines, one verdict:** ClamAV (included), Microsoft Defender, and VirusTotal with your own free key. Each one shows its own status and answer.
- **Simple mode** for a few files: a ROM, a fan translation, a patch, a suspicious download.
- **Composite mode** for a game or program folder: it lists everything, checks each unique file once, and starts with the riskiest ones. Vetto picks the mode for you, and you can switch it.
- **Looks at the file itself too:** digital signature, real type against the extension (`invoice.pdf.exe`), protected code, and Windows DLL names where they don't belong.
- **Resume:** a scan stopped by a power cut, a crash or Cancel can go on for 3 days. Answers are reused only for files that haven't changed.

### Explanations
- **Every reason names its source**, what it saw, and when.
- **Crack tools are their own category.** That explains the alerts, but Vetto reminds you that a crack can also carry malware.
- **Independent groups, not raw votes:** antivirus engines that share the same signatures count as one on VirusTotal.
- **Likely false positives are pointed out**, and the original alert stays visible.
- **What could not be checked is listed**, such as files that are too large or protected by a password.

<p align="center">
  <img src="docs/images/home.png" width="49%" alt="Home screen: drop a file or a folder, and choose the mode">
  <img src="docs/images/detail.png" width="49%" alt="File detail: 39 of 66 VirusTotal engines, 17 independent groups, unsigned, and a note that it behaves like a crack">
</p>

### Reports and settings
- **A JSON report for every scan**, including the ones that fail. Open old ones in **History**, or a report file from another computer.
- **Performance presets** (Light, Balanced, Fast), and a choice of which files ClamAV checks, to make big game folders faster.
- **Light, dark, or follow Windows** theme; **English or Portuguese**.
- **Updates only when you ask**, from **Settings → Updates**. Each one is checked against its signature and SHA-256 before it is installed.

<p align="center">
  <img src="docs/images/history.png" width="49%" alt="History: saved reports with the verdicts Suspicious, Nothing found, Dangerous, Inconclusive, and an error">
  <img src="docs/images/settings.png" width="49%" alt="Settings: VirusTotal key, ClamAV database, Defender, performance, theme and language">
</p>

<p align="center"><sub>Screenshots use sample data.</sub></p>

## What it never does

- It never **runs** the file being checked.
- It never **uploads** a file. VirusTotal only receives its SHA-256 hash.
- It never **moves, deletes or quarantines** anything.
- It never **disables Defender** or adds exclusions. Defender keeps working as usual, so its real-time protection may still remove a file.
- It never **hides an error.** If an engine fails, the scan stops and says so, with no verdict.

## Download and install

1. Download **`Vetto_<version>_x64-setup.exe`** from the [latest release](https://github.com/NavesDev/vetto-scanner/releases/latest).
2. Run it. It installs **for your user only, with no admin rights**.
3. Open Vetto and accept the **ClamAV database** download (about 110 MB). Scans need it.

Each release also has a `.sha256` file to check the download:
```powershell
(Get-FileHash .\Vetto_*_x64-setup.exe -Algorithm SHA256).Hash
```

**Requirements:** 64-bit Windows 10 or 11, with Microsoft Defender available.

> [!WARNING]
> The installer isn't code-signed yet. SmartScreen may warn about it, and Windows 11 with **Smart App Control** on may block it.

### VirusTotal key (optional)
Without a key, the local engines still run, and Vetto tells you that coverage is lower. To add one, create a free account at [virustotal.com](https://www.virustotal.com/), copy your API key, and save it in **Settings**. It is stored in Windows Credential Manager. The free API allows 4 lookups per minute and 500 per day, and may not be used in commercial products.

### Test builds
Every change that lands on the `dev` branch is published as **Vetto Dev**, a [pre-release](https://github.com/NavesDev/vetto-scanner/releases) that installs next to Vetto with its own data. Use it to try changes before they reach a stable release.

## Verdicts

| Verdict | What it means | Exit code |
|---|---|---|
| **Nothing found** | Every required engine ran and nothing relevant came up | `0` |
| **Suspicious** | There are alerts without evidence of specific malware, or code that cannot be read | `10` |
| **Dangerous** | Specific malware was detected, or many independent engines agree | `20` |
| **Inconclusive** | Something could not be fully checked, and nothing worse was found | `30` |
| _Error_ | Something failed, so there is no verdict | `2` |

A folder gets the worst verdict among its files. Being unsigned never raises the verdict on its own. The rules are fixed and public, with no AI and no mystery score: see [verdict rules](docs/verdict-rules.md). Their thresholds are still provisional and may change before 1.0.

## Command line

The installer includes `vetto.exe`, which gives the same verdict as the app. It isn't added to the `PATH`, so call it by its full path:

```powershell
& "$env:LOCALAPPDATA\Vetto\vetto.exe" scan "D:\Downloads\patch.zip"
```

```text
vetto scan <path>... [--mode auto|simple|composite] [--json] [--offline]
                     [--performance light|balanced|fast] [--clamav all|executables|off]
vetto scan --resume                     # go on with the last unfinished scan
vetto report list | latest | show <id | file.json> [--json]
vetto engines status | update
vetto update check | install
vetto config set-key | clear-key        # the key is read without showing it
```

For scripts and agents, `--json` prints only the [JSON report](docs/report-schema.json) to stdout, and progress goes to stderr. The exit codes are in the table above.

## Development

Vetto is a **Rust core** used by a command line and a **Tauri 2** app with a **React + TypeScript** UI. The core owns every rule; the app and the command line only show its report.

```
crates/vetto-core/   engines, file analysis, verdict rules, reports, updates
crates/vetto-cli/    the vetto command
app/src-tauri/       the desktop app and its installer
ui/                  React + TypeScript + Vite
scripts/             bundled ClamAV, installer and release scripts
docs/                specification, architecture, rules, mockup
```

You need [Rust](https://rustup.rs/) and [Node.js](https://nodejs.org/) 22 or newer, on Windows.

```powershell
npm --prefix ui install
npm --prefix ui run dev              # the UI in a browser with sample data, http://localhost:5173
npm --prefix ui test
cargo test --workspace --exclude vetto-app
.\scripts\prepare-clamav.ps1         # once: downloads ClamAV and checks its SHA-256
.\scripts\build-installer.ps1        # the UI, the command line, the app and the installer
```

### Contributing and releases
Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Changes go to **`dev`**, which publishes a Vetto Dev pre-release. Once approved, `dev` is merged into **`main`** with a merge commit, and [release-please](https://github.com/googleapis/release-please) prepares the stable version and its changelog. Commits follow [Conventional Commits](https://www.conventionalcommits.org/).

### Documentation
- [Specification](docs/specification.md): what Vetto does.
- [Architecture](docs/architecture.md): how it's built, and why.
- [Verdict rules](docs/verdict-rules.md) and [error policy](docs/error-policy.md).
- [Interactive mockup](docs/mockup/index.html): open it in a browser.

## Disclaimer
No scanner catches everything. _Nothing found_ means these engines found nothing, not that the file is harmless.

## License
[MIT](LICENSE). Vetto includes ClamAV 1.5.5, which is GPLv2 and runs as a separate process: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
