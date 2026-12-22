<#
.SYNOPSIS
  Puts the ClamAV files Vetto ships into app/src-tauri/clamav (not committed).

.DESCRIPTION
  Uses the official Cisco-Talos Windows ZIP. Checks its SHA-256 before
  extracting anything, then copies only what scanning and updating need
  (docs/architecture.md, "Portable ClamAV"). Without -Zip it downloads the
  release from GitHub.
#>
param(
    [string]$Zip,
    [string]$Version = "1.5.5",
    [string]$Sha256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root "app\src-tauri\clamav"
$name = "clamav-$Version.win.x64"
$work = Join-Path ([IO.Path]::GetTempPath()) "vetto-prepare-clamav"

if (-not $Zip) {
    New-Item -ItemType Directory -Force $work | Out-Null
    $Zip = Join-Path $work "$name.zip"
    $url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$Version/$name.zip"
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $Zip -UseBasicParsing
}

$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Zip).Hash.ToLowerInvariant()
if ($actual -ne $Sha256) {
    throw "SHA-256 mismatch for ${Zip}: expected $Sha256, got $actual"
}

$extract = Join-Path $work "extract"
if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
Expand-Archive -LiteralPath $Zip -DestinationPath $extract
$src = Join-Path $extract $name

$files = @(
    "clamscan.exe", "freshclam.exe", "libclamav.dll", "libfreshclam.dll", "libclamunrar.dll",
    "libclamunrar_iface.dll", "libclammspack.dll", "libcrypto-3-x64.dll", "libssl-3-x64.dll",
    "libcurl.dll", "libxml2.dll", "pcre2-8.dll", "nghttp2.dll", "libbz2.dll", "json-c.dll",
    "pthreadVC3.dll", "concrt140.dll", "vcruntime140.dll", "vcruntime140_1.dll", "COPYING.txt"
)
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
New-Item -ItemType Directory -Force $dest | Out-Null
foreach ($f in $files) { Copy-Item -LiteralPath (Join-Path $src $f) -Destination $dest }
Get-ChildItem -LiteralPath $src -Filter "msvcp140*.dll" | Copy-Item -Destination $dest
Copy-Item -Recurse -LiteralPath (Join-Path $src "certs") -Destination $dest
Copy-Item -Recurse -LiteralPath (Join-Path $src "COPYING") -Destination $dest

$size = (Get-ChildItem -Recurse -File $dest | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("ClamAV {0} ready in {1} ({2:N1} MB)" -f $Version, $dest, $size)
Remove-Item -Recurse -Force $extract
