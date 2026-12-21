# Vetto

**A file checker for Windows that explains _why_ a file was flagged.**

Vetto runs several engines over a file or a folder (ClamAV, Microsoft Defender and, with your own key, VirusTotal by hash) and turns their answers into one verdict with the reasons behind it. It separates "unsigned" from "detected as malware", groups crack and hack-tool labels, and tells you what it could not check.

> **Vetto never says "safe".** It says what it found, what it could not verify, and how much to trust that.

Status: pre-release. Nothing is published yet. See [docs/specification.md](docs/specification.md).

## What it does

- **Simple mode** for one or a few files (a ROM, a fan translation, a patch, a suspicious download) or an archive.
- **Composite mode** for a game or program folder with many executables and DLLs: it inventories everything, scans each unique file once, and checks the riskiest files first.
- **Four verdicts**, always with reasons: _Nothing found_, _Suspicious_, _Dangerous_, _Inconclusive_. A system failure is shown as an error, never as a verdict.
- **A status per engine**: ClamAV, Defender and VirusTotal each report their own result.
- **A JSON report for every scan**, saved in `%LOCALAPPDATA%\Vetto\reports\`, readable by people and agents.
- A desktop app and a CLI (`vetto`) that give the same verdict for the same input.

## What it never does

- It never runs the file being checked.
- It never uploads a file. VirusTotal is queried by SHA-256 only.
- It never moves, deletes or quarantines anything.
- It never disables Defender or adds exclusions.
- It never hides an error: if an engine, the disk or the VirusTotal API fails, the scan stops and says so.

## CLI

```text
vetto scan <path> [--mode auto|simple|composite] [--json] [--offline]
vetto report list | show <id> | latest [--json]
vetto engines status | update
vetto update check | install
vetto config set-key        # reads the VirusTotal key without echoing it
```

| Exit code | Meaning |
|---|---|
| `0` | Nothing found |
| `10` | Suspicious |
| `20` | Dangerous |
| `30` | Inconclusive |
| `2` | Error (system failure, no verdict) |

With `--json`, stdout holds only the JSON report; progress goes to stderr.

## VirusTotal key

VirusTotal is optional. Without a key, the local engines still run and the report says that coverage is lower. Use your own free key from virustotal.com: Vetto stores it in Windows Credential Manager (or reads `VT_API_KEY` in the CLI) and never ships a key of its own. The free public API allows 4 lookups per minute and 500 per day, and may not be used in commercial products.

## Building

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CLAUDE.md](CLAUDE.md).

## License

MIT, see [LICENSE](LICENSE). Vetto bundles ClamAV, which is GPLv2 and runs as a separate process; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
