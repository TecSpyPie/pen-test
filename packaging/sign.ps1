# Sign the built exes with signtool using a PFX. Finds signtool under the Windows SDK.
# Usage: packaging\sign.ps1 -PfxPath path\to\cert.pfx -Password secret
param(
  [Parameter(Mandatory=$true)][string]$PfxPath,
  [string]$Password,
  [string]$TimestampUrl = "http://timestamp.digicert.com",
  [string[]]$Files
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Files -or $Files.Count -eq 0) {
  $Files = @("$root\dist\pentoolkit.exe", "$root\dist\pentoolkit-setup.exe")
}
$arch = $env:PROCESSOR_ARCHITECTURE.ToLower()   # amd64 | arm64 | x86
$prefArch = if ($arch -eq "amd64") { "x64" } elseif ($arch -eq "arm64") { "arm64" } else { "x86" }
$all = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue
$signtool = $all | Where-Object { $_.FullName -match "\\$prefArch\\" } | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { $signtool = $all | Sort-Object FullName -Descending | Select-Object -First 1 }
if (-not $signtool) { throw "signtool.exe not found - install the Windows SDK." }
Write-Host "Using $($signtool.FullName)"
foreach ($f in $Files) {
  if (-not (Test-Path $f)) { Write-Warning "skip missing $f"; continue }
  & $signtool.FullName sign /fd SHA256 /f $PfxPath /p $Password /tr $TimestampUrl /td SHA256 $f
  if ($LASTEXITCODE -ne 0) { throw "signing failed for $f" }
}
foreach ($f in $Files) {
  if (Test-Path $f) { & $signtool.FullName verify /pa $f }
}
