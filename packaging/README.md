# Packaging pentoolkit for Windows

Two artefacts land in `dist\`:

| File | What it is |
|---|---|
| `pentoolkit.exe`        | standalone single-file CLI (~9 MB). No Python needed on the target. |
| `pentoolkit-setup.exe`  | per-user installer (~11 MB). Installs to `%LOCALAPPDATA%\Programs\pentoolkit` and adds it to the user PATH. |

## Rebuild from source

Prereqs (one-time): `python -m pip install pyinstaller` and Inno Setup 6
(`winget install JRSoftware.InnoSetup`).

```powershell
# 1) build the standalone exe
powershell -File packaging\build_exe.ps1
#    -> dist\pentoolkit.exe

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

# uninstall
& "$env:LOCALAPPDATA\Programs\pentoolkit\unins000.exe" /VERYSILENT
```

## Notes

- The exe excludes the `zimzilla` package to stay lean. `--zimzilla` still writes
  findings into `%ZIMZILLA_HOME%\hunts\<slug>\` using the fallback slug, which
  matches ZimZilla's own `scope_slug` for ordinary host/domain targets.
- Build is unsigned. Windows SmartScreen may warn on first run of an unsigned exe;
  for distribution you would code-sign both exes with an Authenticode certificate.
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