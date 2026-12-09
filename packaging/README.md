# Packaging pentoolkit for Windows

Three artefacts land in `dist\`:

| File | What it is |
|---|---|
| `pentoolkit.exe`        | standalone single-file CLI (~9 MB). No Python needed on the target. |
| `pentoolkit-desktop.exe` | standalone Windows desktop app with dashboard and buttons. |
| `pentoolkit-setup.exe`  | per-user installer (~11 MB). Installs to `%LOCALAPPDATA%\Programs\pentoolkit` and adds it to the user PATH. |

The installer adds Start Menu shortcuts for **pentoolkit Desktop** and
**Command-line help**. The desktop app includes the assessment flow, all existing
tool commands, domain/IPv4/IPv6 options, an offline CTF lab, incoming alerts
from local or SSH-read server logs, and optional Nmap host discovery and limited
TCP checks. The Toolbox also analyzes network/DNS CSV logs offline for possible
beaconing and DNS anomalies. Nmap is a separate install; the app does not bundle or install it.
From a new PowerShell window, run `pentoolkit start` for the guided CLI flow.

## Rebuild from source

Prereqs (one-time): `python -m pip install pyinstaller` and Inno Setup 6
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
- The distributed build currently has a self-signed development certificate,
  which Windows does not trust by default. For public distribution, sign both
  exes with a trusted Authenticode certificate and timestamp the signatures.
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
