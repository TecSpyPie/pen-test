# pentoolkit

A small, modular toolkit for **authorized** penetration testing. Standard-library
only, so it runs with zero `pip install`. Every capability is read-only or
low-impact by design: passive recon, a conservative crawler, non-destructive HTTP
checks, prioritized reporting, and offline CTF helpers.

> Only point this at systems you own or are explicitly authorized to test.

## Run

```
python -m pentoolkit <command> [options]
```

Global options: `--rate <sec>` (min delay between requests, default 0.5),
`--timeout <sec>`, `--insecure` (skip TLS verification for hosts with broken chains).

## Commands

### assess - everything, into one report (recommended)
```
python -m pentoolkit assess https://example.org --out assessment.html
```
Runs recon -> crawl -> scan -> params -> js, prioritizes the findings, prints a
summary, and writes one consolidated HTML (prioritized findings + an inventory
appendix). Flags: `--crawl-pages N`, `--no-js`, `--format text|json`, `--zimzilla`.

### recon - passive / low-impact reconnaissance
```
python -m pentoolkit recon example.org              # all checks
python -m pentoolkit recon example.org --dns --tls  # pick specific ones
```
DNS, crt.sh subdomains, HTTP fingerprint, TLS cert info. Cookie values are redacted.

### crawl - conservative same-origin crawl
```
python -m pentoolkit crawl https://example.org --max-pages 40 --max-depth 2
```
Robots-aware, same-origin by default, GET-only (never submits a form). Emits JSON
of pages, links, and discovered HTML forms. Flags: `--max-pages`, `--max-depth`,
`--cross-origin`, `--ignore-robots`.

### scan - non-destructive security checks
```
python -m pentoolkit scan https://example.org
python -m pentoolkit scan https://example.org --site --prioritize
python -m pentoolkit scan https://example.org --format json --out report.json
python -m pentoolkit scan https://example.org --site --zimzilla
```
Checks: security headers, cookie attributes, permissive CORS, directory listing,
server-version disclosure, mixed content, unsafe HTTP methods (via OPTIONS), and
open-redirect **parameter observation**. Flags:
- `--site` crawl the whole site and scan the surface (`--crawl-pages N`)
- `--prioritize` score + bucket findings into P0..P4
- `--format text|json|markdown`, `--out <file.md|.html|.json>`
- `--zimzilla` export findings into the sibling ZimZilla campaign

### report - render findings to a shareable document
```
python -m pentoolkit report report.json report.html --prioritize
```

### params - mine + classify parameters
```
python -m pentoolkit params https://example.org --max-pages 40
```
Crawls, then groups every query/form parameter by likely behaviour: identifier,
url-redirect, auth-session, file-path, template-expr, search-filter, sort-order,
pagination, user-html, callback-webhook, or unknown. Values are never retained.

### js - static analysis of in-scope JavaScript
```
python -m pentoolkit js https://example.org          # crawl for same-origin .js
python -m pentoolkit js https://example.org/app.js   # or a direct .js URL
```
Records URL / SHA-256 / size, extracts endpoint-looking strings, and flags
secret *indicators* (AWS/Google/Slack/GitHub tokens, JWTs, private-key blocks,
generic `key=...` assignments). Secret values are reported only as
`[REDACTED_SECRET]` - never echoed.
### ctf - offline encoders / hashing / hash-ID
```
python -m pentoolkit ctf encode base64 "hello"
python -m pentoolkit ctf identify 5f4dcc3b5aa765d61d8327deb882cf99
```
Schemes: base64, base32, hex, url, rot13, binary. Hashing: any `hashlib` algo.

## Prioritization

`score = severity_base x confidence_weight x category_factor`, capped at 10, then
bucketed: `>=8 P0, >=6 P1, >=4 P2, >=2 P3, else P4`. Transparent and repeatable
(not a real CVSS vector). See `prioritize.py`.

## ZimZilla integration

`--zimzilla` (or `pentoolkit.zimzilla_export.export_to_zimzilla`) writes a
timestamped `pentoolkit-<ts>.md` + `.json` into
`<ZIMZILLA_HOME or ~/.zimzilla>/hunts/<scope-slug>/`, the directory ZimZilla's
FINDINGS tab reads. It uses ZimZilla's own `scope_slug` when importable and a safe
fallback otherwise, so neither tool needs to know the other's internals.

## Layout

| File | Role |
|---|---|
| `http.py`            | rate-limited stdlib HTTP client (loads OS trust store) |
| `recon.py`           | DNS, crt.sh subdomains, HTTP fingerprint, TLS info |
| `crawler.py`         | conservative same-origin crawler (pages / links / forms) |
| `scanner.py`         | non-destructive checks, emits `Finding` objects |
| `params.py`          | parameter mining + classification |
| `jsanalysis.py`      | JS endpoint extraction + secret indicators |
| `prioritize.py`      | scoring + P0..P4 bucketing |
| `report.py`          | `Finding` / `Report` model + Markdown/HTML/JSON renderers |
| `zimzilla_export.py` | drop findings into a ZimZilla campaign |
| `ctf.py`             | offline encoders, hashing, hash identification |
| `assess.py`          | one-shot orchestrator -> consolidated HTML |
| `cli.py`             | argparse front-end |

## Tests

Fully offline (a fake HTTP client stands in - no network):

```r
python -m pytest pentoolkit/tests        # if pytest is installed
python pentoolkit/tests/test_pentoolkit.py  # built-in runner, no deps
```

## Notes

- Install `dnspython` for MX/TXT/NS/CNAME in `recon --dns`.
- Some hosts (e.g. certain Cloudflare sites) omit a chain intermediate OpenSSL
  won't fetch; use `--insecure` once you've confirmed it's benign.
- Open-redirect handling is observation only. Actually testing a redirect is
  intrusive (Tier 2) and intentionally left out.
