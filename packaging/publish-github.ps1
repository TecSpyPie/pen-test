# Publish pentoolkit as a GitHub Release.
# PREREQUISITE (interactive, one-time, YOU run it):  gh auth login
#
# Usage:  powershell -File packaging\publish-github.ps1 [-Repo TecSpyPie/pen-test] [-Tag v0.7.0]
param(
  [string]$Repo = "TecSpyPie/pen-test",
  [string]$Tag  = "v0.7.0",
  [switch]$Private
)
$ErrorActionPreference = "Stop"
# PowerShell 7 can turn a nonzero native exit code into a terminating error,
# which is expected while probing for an optional repository/release.
if ($PSVersionTable.PSVersion.Major -ge 7) {
  $PSNativeCommandUseErrorActionPreference = $false
}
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

# ensure the binaries exist
$assets = @("dist\pentoolkit.exe", "dist\pentoolkit-desktop.exe", "dist\pentoolkit-setup.exe")
foreach ($f in $assets) {
  if (-not (Test-Path $f)) { throw "missing $f - build first (packaging\build_exe.ps1)" }
}

# create the repository only if needed, otherwise push the existing checkout
# PowerShell 5 treats native stderr as an error record even when it is redirected;
# temporarily use Continue so an expected "not found" probe reaches its exit check.
$savedErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$repoName = & $gh repo view $Repo --json name --jq .name 2>$null
$repoViewExitCode = $LASTEXITCODE
$ErrorActionPreference = $savedErrorActionPreference
if ($repoViewExitCode -ne 0) {
  $origin = & "$env:ProgramFiles\Git\cmd\git.exe" remote get-url origin 2>$null
  if ($LASTEXITCODE -eq 0) { throw "GitHub repo $Repo was not found, but origin already points to $origin" }
  $visibility = if ($Private) { "--private" } else { "--public" }
  & $gh repo create $Repo $visibility --source . --remote origin --push
  if ($LASTEXITCODE -ne 0) { throw "Could not create or push repository $Repo" }
} else {
  $origin = & "$env:ProgramFiles\Git\cmd\git.exe" remote get-url origin 2>$null
  $expected = "https://github.com/$Repo.git"
  if ($LASTEXITCODE -eq 0 -and $origin.TrimEnd('/') -ne $expected.TrimEnd('/')) {
    throw "origin is $origin; expected $expected"
  }
  if ($LASTEXITCODE -ne 0) {
    & "$env:ProgramFiles\Git\cmd\git.exe" remote add origin $expected
    if ($LASTEXITCODE -ne 0) { throw "Could not add origin $expected" }
  }
  & "$env:ProgramFiles\Git\cmd\git.exe" push -u origin HEAD
  if ($LASTEXITCODE -ne 0) { throw "Could not push the current branch to $Repo" }
}

# provide hashes alongside the downloads
$checksumLines = foreach ($asset in $assets) {
  $hash = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
  "$hash  $([System.IO.Path]::GetFileName($asset))"
}
$checksumPath = "dist\SHA256SUMS.txt"
$checksumLines | Set-Content -LiteralPath $checksumPath -Encoding ascii
$assets += $checksumPath

# create (or update) the release and upload all artifacts
$notesPath = Join-Path $env:TEMP "pentoolkit-$Tag-release-notes.md"
@"
# PenTestToolkit by Tecspypie $Tag for Windows

Includes a per-user installer, standalone desktop app, CLI, and SHA-256 checksums. Projects save scope and imported inventories locally; Nmap XML and OWASP ZAP JSON/XML reports are parsed offline, findings are deduplicated, off-scope records are skipped, and a combined HTML report includes assets and import provenance.

The Projects workspace can import OpenAPI 3.x and Swagger 2.0 contracts from JSON or YAML entirely offline. It inventories routes, auth declarations, parameters and request fields; marks manual review cues such as possible object-level authorization checks; omits known out-of-scope servers; and compares routes with imported ZAP alert paths. These cues are static triage, not confirmed vulnerabilities, and no route match is not proof of coverage.

Compare two saved API contract revisions offline. The diff inventories route, authentication, server, parameter, request/response schema, response-code, and documentation changes; highlights possible authentication weakening, unauthenticated write routes, sensitive field additions, and potential compatibility breaks. Scope-filtered routes and unresolved external schemas are explicitly marked for review. Older saved imports receive a format warning; reimport both source files for response/schema details. Comparisons are saved locally and included in project HTML exports.

The desktop app also provides authorized assessment tools, offline CSV indicators for possible beaconing/DNS anomalies, filterable Windows Firewall and web-log alerts, a 30-minute drop activity chart, correlated burst summaries, and optional rate-limited taskbar notifications.

Nmap host discovery and TCP checks are bounded and require explicit authorization. The Nmap executable is installed separately. Alerts are heuristic indicators, not proof of compromise.

These downloads are not signed by a trusted Authenticode publisher; Windows may show a SmartScreen or publisher warning.
"@ | Set-Content -LiteralPath $notesPath -Encoding utf8
$savedErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$releaseUrl = & $gh release view $Tag --json url --jq .url 2>$null
$releaseViewExitCode = $LASTEXITCODE
$ErrorActionPreference = $savedErrorActionPreference
if ($releaseViewExitCode -eq 0) {
  & $gh release upload $Tag $assets --clobber
} else {
  & $gh release create $Tag $assets --title "PenTestToolkit by Tecspypie $Tag for Windows" --notes-file $notesPath --latest
}
if ($LASTEXITCODE -ne 0) { throw "Could not publish release $Tag" }

Write-Host "`nRelease $Tag published. URL:"
& $gh release view $Tag --json url --jq .url
