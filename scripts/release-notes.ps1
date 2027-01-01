<#
.SYNOPSIS
  Release notes for a Dev build (D11): what changed since the previous Dev
  pre-release, from the Conventional Commit subjects (feat, fix, perf).
  Shown in the release and in the app's update screen. Needs full history
  (actions/checkout with fetch-depth: 0).

.EXAMPLE
  ./scripts/release-notes.ps1 -To HEAD
#>
param(
    [string]$To = "HEAD",
    # Default: the newest v*-dev.* tag that is an ancestor of $To.
    [string]$From
)
$ErrorActionPreference = "Stop"

if (-not $From) {
    $From = git describe --tags --abbrev=0 --match "v*-dev.*" "$To^" 2>$null
    if ($LASTEXITCODE -ne 0) { $From = $null }
}
$range = if ($From) { "$From..$To" } else { $To }
$subjects = git log --no-merges --format=%s $range
if ($LASTEXITCODE -ne 0) { throw "git log failed for $range" }

$sections = [ordered]@{ feat = "New"; fix = "Fixed"; perf = "Faster" }
$lines = foreach ($type in $sections.Keys) {
    foreach ($s in $subjects) {
        if ($s -match "^$type(\([^)]*\))?!?:\s*(.+)$") {
            "- $($sections[$type]): $($Matches[2])"
        }
    }
}
if (-not $lines) { $lines = @("- Maintenance only (no new features or fixes).") }
$lines -join "`n"
