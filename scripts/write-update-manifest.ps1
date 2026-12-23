<#
.SYNOPSIS
  Writes update.json for a signed installer (D11): what `vetto update` and the
  app's "Check for updates" read. Run after the installer is signed.
#>
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Tag,
    [string]$Notes = "",
    [string]$Out = "update.json"
)
$ErrorActionPreference = "Stop"
$name = Split-Path -Leaf $Installer
if ($name -notmatch '^[A-Za-z0-9._-]+\.exe$') { throw "installer name must have no spaces: $name" }
$sig = "$Installer.sig"
if (-not (Test-Path $sig)) { throw "missing signature: $sig" }
$manifest = [ordered]@{
    version   = $Version
    url       = "https://github.com/NavesDev/vetto-scanner/releases/download/$Tag/$name"
    sha256    = (Get-FileHash -Algorithm SHA256 $Installer).Hash.ToLowerInvariant()
    signature = (Get-Content -Raw $sig).Trim()
    notes     = $Notes
}
# UTF-8 without BOM in both Windows PowerShell 5.1 and PowerShell 7.
$path = if ([IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path (Get-Location) $Out }
[IO.File]::WriteAllText($path, ($manifest | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
Write-Host "update.json: $($manifest.version) -> $($manifest.url)"
