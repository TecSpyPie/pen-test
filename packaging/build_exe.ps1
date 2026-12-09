# Build pentoolkit.exe with PyInstaller (run from the repo root).
# Produces dist\pentoolkit.exe (single-file, no Python needed on target).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

python -m PyInstaller `
  --onefile `
  --console `
  --name pentoolkit `
  --icon "$root\packaging\pentoolkit.ico" `
  --version-file "$root\packaging\version_info.txt" `
  --paths $root `
  --exclude-module zimzilla `
  --exclude-module textual `
  --exclude-module litellm `
  --distpath "$root\dist" `
  --workpath "$root\packaging\pyi\build" `
  --specpath "$root\packaging\pyi" `
  "$root\packaging\pentoolkit_entry.py"
if ($LASTEXITCODE -ne 0) { throw "CLI executable build failed with exit code $LASTEXITCODE" }

Write-Host "`nBuilt: $root\dist\pentoolkit.exe"

python -m PyInstaller `
  --onefile `
  --windowed `
  --name pentoolkit-desktop `
  --icon "$root\packaging\pentoolkit.ico" `
  --version-file "$root\packaging\version_info.txt" `
  --paths $root `
  --exclude-module zimzilla `
  --exclude-module textual `
  --exclude-module litellm `
  --distpath "$root\dist" `
  --workpath "$root\packaging\pyi\gui-build" `
  --specpath "$root\packaging\pyi\gui-spec" `
  "$root\packaging\pentoolkit_gui_entry.py"
if ($LASTEXITCODE -ne 0) { throw "Desktop executable build failed with exit code $LASTEXITCODE" }

Write-Host "`nBuilt: $root\dist\pentoolkit-desktop.exe"
