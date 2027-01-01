# Error policy

Vetto is security software. **No error may be swallowed or turned into a bypass.** This document is the closed list that `crates/vetto-core/src/error.rs` implements. Architecture decision D3.

There are exactly two kinds of problem:

| Kind | Whose fault | What happens |
|---|---|---|
| **Gap** | The file's | The scan continues. The file is recorded as not (fully) checked, with path, reason and severity. A gap can never produce _Nothing found_. |
| **System error** | Vetto's, an engine's, the disk's or the network's | The scan stops at once. Engines are cancelled, the report is saved with `status: "error"` and whatever was already checked, **with no verdict**. The CLI exits with `2`. |

**Anything not listed below as a gap is a system error.** In code this is an exhaustive `match`: a new error variant fails to compile until it is classified, and conversion from any unknown error (`std::io::Error` that is not a listed case, `reqwest::Error`, `serde_json::Error`, a panic in a worker) yields `SystemError`.

## Gaps (continue and record)

| Code (`gaps[].reason`) | When | Severity |
|---|---|---|
| `password_protected` | Archive with a password | `high` |
| `too_large` | File above an engine's limit (ClamAV reports it thanks to `--alert-exceeds-max`) | `medium` |
| `archive_limits` | Archive exceeds the extraction limits (size, count, depth) | `medium` |
| `unsupported_format` | An engine cannot read the format; also a symbolic link or junction, which is never followed (detail says so) | `medium` |
| `access_denied` | No read permission on that file (decided 2026-12-21) | `high` |
| `vt_unknown` | VirusTotal returned `404 NotFoundError`: hash never seen | `medium` |
| `vt_quota_exhausted` | VirusTotal quota is exhausted (persistent `429`, see below); remaining files are not looked up | `medium` |
| `vt_engine_gaps` | Some VirusTotal engines reported `timeout`, `failure` or `type-unsupported` | `low` |
| `removed_during_scan` | The file disappeared mid-scan (for example Defender real-time protection removed it). Recorded as a **finding** too, since that removal is itself a signal | `high` |

Severity is informative; it never changes the verdict precedence.

## System errors (stop and show)

| Code (`error.code`) | When |
|---|---|
| `engine_missing` | `clamscan.exe`, the ClamAV database or `MpCmdRun.exe` is not where it should be |
| `engine_crashed` | An engine process exited abnormally or was killed. One exception: `MpCmdRun` ending with `0xC000013A` (stopped from outside, for example its console closed or a Defender update) is tried once more for that file, logged as `defender_retry`; a second time is this error |
| `engine_timeout` | An engine did not answer within its time limit |
| `engine_unexpected_output` | Exit code or output that the adapter does not recognise |
| `clamav_database_invalid` | ClamAV database missing or corrupt |
| `defender_unavailable` | Defender disabled, replaced by another antivirus, or `MpCmdRun` fails (`hr = 0x…`) |
| `io_failure` | Disk or read failure that is not the file's own (see `access_denied`) |
| `vt_auth` | `401 WrongCredentialsError`, `UserNotActiveError`, `AuthenticationRequiredError` |
| `vt_client` | `400`, `403`, `409`, `424`: probable bug or access denied |
| `vt_server` | `500`, `502`, `503 TransientError`, `504 DeadlineExceededError` after 3 attempts |
| `vt_network` | No internet, DNS, TLS or timeout after 3 attempts |
| `vt_invalid_response` | Invalid JSON, missing required field, unknown error code |
| `report_write_failed` | The report could not be saved (shown to the user; the CLI still exits `2`) |
| `clamav_update_failed` | `vetto engines update`: FreshClam could not update the ClamAV database (no connection, mirror refused, disk full). Never inside a scan |
| `update_failed` | Checking for or downloading a Vetto update failed (no connection, GitHub error, a manifest that does not parse). Never inside a scan; nothing is installed |
| `update_rejected` | A downloaded update's SHA-256 or signature does not match, or its address is not this project's releases. The file is deleted and nothing is installed |
| `resume_unreadable` | The journal of an unfinished scan (D13) cannot be read: a bad line, another format, or a read error. Nothing is resumed; the user can discard it, and a new scan replaces it. A line cut short at the very end (power cut) is not an error: it is dropped |
| `internal` | Any unexpected failure, including a panic in a worker |

## VirusTotal responses

The error code comes in `{"error":{"code":…}}`. Classify by that code, not by HTTP status alone.

| Response | Action | Result |
|---|---|---|
| `200` | Parse and validate the JSON | Engine result |
| `404 NotFoundError` | Nothing | Gap `vt_unknown` |
| `429 QuotaExceededError`, `429 TooManyRequestsError` | Wait 60 s and retry, up to 3 times | Still `429`: engine status `quota_exhausted`; remaining files get gap `vt_quota_exhausted`; local engines continue |
| `500`, `502`, `503`, `504` | Retry up to 3 times with growing back-off (2 s, 8 s, 30 s) | Still failing: system error `vt_server` |
| No internet, DNS, TLS, timeout | Retry up to 3 times with growing back-off | Still failing: system error `vt_network` |
| `401` (any of the three codes) | Do not retry | System error `vt_auth` |
| `400`, `403`, `409`, `424` | Do not retry | System error `vt_client` |
| Invalid JSON, missing field, unknown code | Do not retry | System error `vt_invalid_response` |

**Minute or day?** VirusTotal uses the same `429` for the per-minute, daily and monthly quotas. After 3 attempts one minute apart, the per-minute limit would have passed, so a persistent `429` means the daily or monthly quota (user decision: a status, not a stop). `GET /users/{key}/overall_quotas`, read before the scan and between batches, confirms it without spending a lookup. The daily quota resets at 00:00 UTC.

Every attempt and the final answer are recorded in the report (`engines.virustotal.attempts`). The quota URL carries the key in its path and is **never logged**.

## Engine specifics

- **ClamAV** exit codes are its own (0 clean, 1 found, 2 error) and are never passed through as Vetto's.
- **Defender** `MpCmdRun` returns `2` both for "threat found" and for failures. The adapter reads stdout: a `LIST OF DETECTED THREATS` block means a detection; `CmdTool: Failed with hr = 0x…` means an error (missing file `0x80070002` is `io_failure` or `removed_during_scan`, depending on whether the file existed when the scan started). See the spike in [architecture.md](architecture.md#spike-results).

## Rules for code

- No empty `catch`/`Err(_) => {}`, no `unwrap_or_default()` or `.ok()` on an engine result, no silent retry.
- `unwrap`/`expect` are denied by Clippy outside tests.
- Every error path has a test (fault injection: fake engine binaries, mock VirusTotal server, read-only and vanishing files).
- When in doubt, deny: _Inconclusive_, never _Nothing found_.
