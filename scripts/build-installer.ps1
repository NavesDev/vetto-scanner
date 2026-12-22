<#
.SYNOPSIS
  Builds the per-user NSIS installer: UI, CLI, bundled ClamAV, then the app.

.DESCRIPTION
  vetto.exe goes next to vetto-app.exe so the CLI finds the same clamav\
  folder (vetto-core/src/locations.rs). Run scripts/prepare-clamav.ps1 first.
  Set CARGO_TARGET_DIR to a short folder on deep checkouts (LNK1104).
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "app\src-tauri"

if (-not (Test-Path (Join-Path $src "clamav\clamscan.exe"))) {
    throw "app\src-tauri\clamav is missing: run scripts\prepare-clamav.ps1"
}

function Invoke-Step([string]$what, [scriptblock]$cmd) {
    Write-Host "== $what"
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" }
}

Push-Location $root
try {
    Invoke-Step "UI" { npm --prefix ui ci; npm --prefix ui run build }
    Invoke-Step "CLI" { cargo build --release -p vetto-cli }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
    $bin = Join-Path $src "bin"
    New-Item -ItemType Directory -Force $bin | Out-Null
    Copy-Item (Join-Path $target "release\vetto.exe") $bin -Force
    Invoke-Step "Installer" { & (Join-Path $root "ui\node_modules\.bin\tauri.cmd") build }
    Get-ChildItem (Join-Path $target "release\bundle\nsis\*.exe") | ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant()
        Write-Host ("{0}  {1:N1} MB  sha256 {2}" -f $_.Name, ($_.Length / 1MB), $hash)
    }
}
finally {
    Pop-Location
}
