# Verdict rules

**Rules version: `0.1.0-provisional`.** Recorded in every report as `rulesVersion`.

This is the **only** place where thresholds and weights live. Code reads them from `crates/vetto-core/src/verdict/rules.rs`, which mirrors this file; a test checks that the constants below match. Changing a threshold means changing both, bumping `rulesVersion`, and re-running the calibration cases. Architecture decision D5.

No AI in the core. An agent may read the JSON report and give an opinion, but it never changes the verdict.

## Verdicts

| Verdict | JSON | When | CLI exit |
|---|---|---|---|
| Nothing found | `nothing_found` | Every required engine ran, no relevant signal, **no gap** | `0` |
| Suspicious | `suspicious` | Antivirus alerts without evidence of specific malware, or code that cannot be read (obfuscated, packed with a protector) | `10` |
| Dangerous | `dangerous` | Specific detection (stealer, ransomware, remote access, …) or broad independent agreement | `20` |
| Inconclusive | `inconclusive` | At least one file could not be (fully) checked for a reason of its own, and nothing worse was found | `30` |
| _(error)_ | `null`, `status: "error"` | System failure; no verdict | `2` |

**Precedence:** dangerous > suspicious > inconclusive > nothing found. A folder's verdict is the highest verdict among its files plus any folder-level gap. Gaps are listed even when the verdict is something else.

**Required engines:** ClamAV and Defender, always. VirusTotal when a key is configured and `--offline` is not set. A required engine that did not run for a file is a gap for that file, unless it is a system error (then the scan stops).

## Signals

Each reason in the report has `source`, `category`, what it saw, and `analyzedAt`. No 0–100 score.

### VirusTotal detections

1. **Count shown always**, as `detected / total` (for example "39 of 66"), where `detected = malicious` and `total = malicious + suspicious + undetected + harmless`. `timeout`, `failure` and `type-unsupported` are engine gaps, not "clean", and are excluded from `total`.
2. **Independent groups, not raw votes.** Engines that share a signature base count as one group:
   - Known OEM groups (versioned list in `rules.rs`): **BitDefender group** = BitDefender, ALYac, eScan, GData, Emsisoft, MAX, Arcabit, VIPRE, Trellix (FireEye), MicroWorld-eScan.
   - Same normalized label: lowercase, drop generic prefixes (`trojan.`, `gen:`, `win32/`, `w32.`, `heur:`), drop trailing variant suffixes (`.a`, `!mtb`, `#1`, hex ids). Engines whose normalized family token is equal join one group.
   - `independentGroups` is what the thresholds below use.
3. **Label categories** (first match wins, from `popular_threat_classification` and per-engine labels):

| Category | Example tokens |
|---|---|
| `specific_malware` | `stealer`, `infostealer`, `ransom`, `rat`, `backdoor`, `banker`, `keylogger`, `miner`, `redline`, `lumma`, `vidar`, `agenttesla`, `njrat`, `asyncrat` |
| `crack_tool` | `crack`, `hacktool`, `keygen`, `gamehack`, `patcher`, `kepavll`, `riskware.crack` |
| `pua` | `pua`, `pup`, `adware`, `riskware`, `bundler` |
| `packer` | `packer`, `packed`, `vmprotect`, `themida`, `obfuscated` |
| `generic` | `generic`, `gen`, `heuristic`, `malicious`, `ai`, `ml`, `score`, `suspicious`, `trojan` with no family |

### Thresholds (PROVISIONAL, open question 1)

> **To be calibrated with real cases and confirmed by the user before v1.0.** Values below are a starting point chosen so that the 2026-12-21 cases land where the briefing says.

| Constant | Value | Meaning |
|---|---|---|
| `DANGEROUS_SPECIFIC_GROUPS` | `2` | `specific_malware` labels from at least this many independent groups → **dangerous** |
| `DANGEROUS_BROAD_GROUPS` | `20` | At least this many independent malicious groups → **dangerous**, unless more than half of the labels are `crack_tool` |
| `DANGEROUS_SANDBOX` | `true` | A VirusTotal sandbox verdict `malicious` **plus** at least one `specific_malware` group → **dangerous** |
| `FP_MAX_GROUPS` | `2` | At most this many independent groups … |
| `FP_CATEGORIES` | `generic`, `packer`, `pua` | … all in these categories, no sandbox malicious and no strong local signal → observation **"probable false positive"** |

Any VirusTotal malicious group that does not meet a _dangerous_ rule makes the file **suspicious**.

### Crack is its own category

Neither false positive nor confirmed malware. A file whose labels are mostly `crack_tool` gets the reason "behaves like a crack; malware cannot be ruled out". It is never a green signal and never lowers a verdict.

### "Probable false positive" is an observation, not a verdict

It appears only when the `FP_*` rule above holds. The verdict stays **suspicious** and the original alert stays visible.

### Local engines

| Signal | Effect |
|---|---|
| ClamAV detection, `specific_malware` label | dangerous |
| ClamAV detection, other label (for example `PUA.Win.Adware`) | suspicious |
| ClamAV `Heuristics.Limits.Exceeded` / `Limits.Exceeded` | **gap** `too_large` or `archive_limits`, not a detection |
| Defender detection, `specific_malware` family (`PWS:`, `Ransom:`, `Backdoor:`, `Trojan:…Stealer`) | dangerous |
| Defender detection, other (`HackTool:`, `PUA:`, `Program:`) | suspicious |
| File removed by Defender during the scan | suspicious + gap `removed_during_scan` |

### Static analysis

| Signal | Effect |
|---|---|
| Real type differs from extension, executable hidden as data, double extension (`.pdf.exe`) | suspicious |
| Protector or obfuscator detected (VMProtect, Themida) | suspicious ("code that cannot be read", decided) |
| Broken signature, or file altered after signing | suspicious |
| Windows system DLL name (`winmm.dll`, `version.dll`, `dinput8.dll`, …) outside `System32`/`SysWOW64` | reason (raises suspicion); suspicious when combined with unsigned or invalid signature (**proposal, confirm**) |
| Steam emulator DLL (`steam_api*.dll` not signed by Valve) | reason only |
| Unsigned | reason only. **Unsigned alone never raises the verdict.** |
| Valid signature from a known publisher | reason towards false positive; never lowers a verdict |

## Calibration cases (2026-12-21)

Recorded VirusTotal responses live in `tests/fixtures/virustotal/`. Expected results under the provisional rules:

| File | VT | ClamAV | Expected |
|---|---|---|---|
| `OnlineFix64.dll` | 39/66 | none | **suspicious**, crack category, VMProtect |
| `winmm.dll` | 22/69 | none | **suspicious**, system DLL out of place |
| `StubDRM64.dll` | 6/68 | none | **suspicious**, mostly gamehack/PUA |
| `steam_api64.dll` (emulator) | 0/69 | none | **nothing found** (invalid signature alone is a reason only) |
| `VisualCppRedist_AIO` | 1/67 | `PUA.Win.Packer` | **suspicious** + "probable false positive" |
| `SparkingZERO-Win64-Shipping.exe` | 0/68 | `PUA.Win.Adware` | **suspicious** (ClamAV alone) |
| `UEPrereqSetup_x64.exe` | 0/63 | `Limits.Exceeded` | **inconclusive** (gap, not detection) |

The folder holding all of these is **suspicious**, with the gaps listed.
