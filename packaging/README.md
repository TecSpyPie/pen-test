# Packaging PenTestToolkit by Tecspypie for Windows

Three artefacts land in `dist\`:

| File | What it is |
|---|---|
| `pentoolkit.exe`        | standalone single-file CLI (~9 MB). No Python needed on the target. |
| `pentoolkit-desktop.exe` | standalone Windows desktop app with dashboard and buttons. |
| `pentoolkit-setup.exe`  | per-user installer (~11 MB). Installs to `%LOCALAPPDATA%\Programs\pentoolkit` and adds it to the user PATH. |

The installer adds Start Menu shortcuts for **PenTestToolkit Desktop** and
**Command-line help**. The desktop app includes the assessment flow, all existing
tool commands, domain/IPv4/IPv6 options, an offline CTF lab, incoming alerts
from local web logs, a local Windows Firewall log, or SSH-read server logs,
plus optional Windows taskbar notifications and filterable in-memory alerts.
Firewall drops are correlated by source, protocol, and destination port; the
monitor shows a 30-minute activity chart and batches burst notifications.
It also provides bounded Nmap host discovery and limited TCP checks, and offline
network/DNS CSV analysis for possible beaconing and DNS anomalies. Nmap is a
separate install; the app does not bundle or install it. Firewall monitoring
does not enable or change firewall logging; see the [Windows logging guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging).
From a new PowerShell window, run `pentoolkit start` for the guided CLI flow.

The **Projects** page saves scope and imported results locally. It can import
Nmap XML and OWASP ZAP JSON/XML reports without contacting targets, deduplicate
matching findings, and export one HTML report with assets, ports, findings, and
import history. Imports retain only the exact saved host or addresses within a
declared CIDR; off-scope records are counted and skipped. Raw ZAP
request/response evidence is not retained.

Projects also accept OpenAPI 3.x and Swagger 2.0 contracts in JSON or YAML. The
offline inventory shows routes, declared authentication, parameters and request
fields, and manual review cues for possible object/property authorization issues.
Known out-of-scope servers are omitted, uncertain servers are flagged, and
documented routes can be compared with imported ZAP alert paths. These are review
cues rather than confirmed vulnerabilities; no path match is not proof of missing
test coverage. External `$ref` files are not fetched. PyYAML is bundled in the
desktop executable for YAML imports.

Import two API spec versions and use **Compare API specs…** to create a local
comparison in the **API Diffs** tab. It records route additions/removals, auth and
server changes, request/response parameters and fields, response types and status
codes, plus documentation edits. New unauthenticated write routes and sensitive
field additions receive manual review cues. Breaking changes are potential client
compatibility issues, not runtime findings. Saved comparisons appear in the
combined HTML report; scope-filtered and incomplete schemas are called out.
If a saved contract predates the current inventory format, reimport both source
files to compare response and authorization-scope details.

## Rebuild from source

Prereqs (one-time): `python -m pip install pyinstaller pyyaml` and Inno Setup 6
(`winget install JRSoftware.InnoSetup`).

```powershell
# 1) build the standalone CLI and desktop app
powershell -File packaging\build_exe.ps1
#    -> dist\pentoolkit.exe and dist\pentoolkit-desktop.exe

# 2) build the installer
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" packaging\pentoolkit.iss
#    -> dist\pentoolkit-setup.exe
```

## Install / uninstall

```powershell
# install silently (per-user, no admin)
dist\pentoolkit-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
# then open a NEW terminal so PATH refreshes:
pentoolkit --version
pentoolkit start

# uninstall
& "$env:LOCALAPPDATA\Programs\pentoolkit\unins000.exe" /VERYSILENT
```

## Notes

- The exe excludes the `zimzilla` package to stay lean. `--zimzilla` still writes
  findings into `%ZIMZILLA_HOME%\hunts\<slug>\` using the fallback slug, which
  matches ZimZilla's own `scope_slug` for ordinary host/domain targets.
- The distributed build is unsigned. Windows may display SmartScreen or
  publisher warnings. For public distribution, sign the exes with a trusted
  Authenticode certificate and timestamp the signatures.
- Entry point: `packaging\pentoolkit_entry.py` -> `pentoolkit.cli:main`.

## Icon

`packaging\pentoolkit.ico` is generated with pure stdlib (no Pillow) by
`make_icon.py` - a dark tile with a green radar/crosshair motif, sizes
16/32/48/64/128/256. Regenerate with:

```powershell
python -I packaging\make_icon.py
```

`build_exe.ps1` passes it via `--icon`; the installer uses it via `SetupIconFile`.

## Code signing

The exes are unsigned by default. To sign:

```powershell
# one-time, for testing the pipeline only (self-signed):
powershell -File packaging\make-dev-cert.ps1          # -> packaging\dev-codesign.pfx

# sign both exes with a PFX (dev or a real Authenticode cert):
powershell -File packaging\sign.ps1 -PfxPath <cert.pfx> -Password <pw>
```

`sign.ps1` auto-locates `signtool.exe` under the Windows SDK and timestamps the
signature. A self-signed cert will fail `verify /pa` (untrusted root) - that is
expected; distribute with a cert from a trusted CA. Never commit `.pfx` files
(see the .gitignore).
