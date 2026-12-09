# Publish pentoolkit as a GitHub Release.
# PREREQUISITE (interactive, one-time, YOU run it):  gh auth login
#
# Usage:  powershell -File packaging\publish-github.ps1 [-Repo pentoolkit] [-Tag v0.1.0] [-Private]
param(
  [string]$Repo = "pentoolkit",
  [string]$Tag  = "v0.1.0",
  [switch]$Private
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Git for Windows may be installed without its cmd directory on PATH. Ensure
# gh can invoke git for repository creation and pushing.
$gitCmd = Join-Path $env:ProgramFiles "Git\cmd"
if ((Test-Path (Join-Path $gitCmd "git.exe")) -and ($env:PATH -notlike "*$gitCmd*")) {
  $env:PATH = "$gitCmd;$env:PATH"
}

# locate gh
$gh = (Get-Command gh -ErrorAction SilentlyContinue).Source
if (-not $gh) { $gh = "$env:ProgramFiles\GitHub CLI\gh.exe" }
if (-not $gh -or -not (Test-Path $gh)) { throw "gh not found; install GitHub CLI (winget install GitHub.cli)" }

# confirm auth
& $gh auth status 2>$null
if ($LASTEXITCODE -ne 0) { throw "not authenticated - run:  gh auth login" }

# ensure the exes exist
foreach ($f in @("dist\pentoolkit.exe","dist\pentoolkit-setup.exe")) {
  if (-not (Test-Path $f)) { throw "missing $f - build first (packaging\build_exe.ps1)" }
}

# create the GitHub repo from this local repo and push (skips if it already exists)
$vis = if ($Private) { "--private" } else { "--public" }
& $gh repo create $Repo $vis --source . --remote origin --push 2>$null

# create (or update) the release and upload both exes as assets
$notes = "pentoolkit $Tag - standalone CLI (pentoolkit.exe) and per-user Windows installer (pentoolkit-setup.exe). Unsigned; SmartScreen may warn."
& $gh release view $Tag 2>$null
if ($LASTEXITCODE -eq 0) {
  & $gh release upload $Tag "dist\pentoolkit.exe" "dist\pentoolkit-setup.exe" --clobber
} else {
  & $gh release create $Tag "dist\pentoolkit.exe" "dist\pentoolkit-setup.exe" --title "pentoolkit $Tag" --notes $notes
}

Write-Host "`nRelease $Tag published. URL:"
& $gh release view $Tag --json url --jq .url
