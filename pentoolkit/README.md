# PenTestToolkit by Tecspypie

A small, modular toolkit for **authorized** penetration testing. The CLI uses only
the Python standard library. The Windows desktop build bundles PyYAML for offline
OpenAPI YAML imports. Network features are rate-limited and focused on read-only
or low-impact assessment; imported reports and API contracts are processed locally.

> Only point this at systems you own or are explicitly authorized to test.

## Run

```
python -m pentoolkit <command> [options]
```

On Windows, after installing the setup exe, open a new PowerShell window and run
`pentoolkit start` for a guided first assessment. Running `pentoolkit` with no
arguments shows the quick-start commands and help.

The installer also adds a desktop app with a dashboard, target-type and request
options, buttons for each toolkit command, saved assessment projects, a local log
alert monitor, and an offline CTF lab. Launch **PenTestToolkit Desktop** from the Start Menu. The Toolbox
can also analyze a local network/DNS events CSV for possible beaconing and DNS
anomalies, entirely offline.
The target selector supports domains, IPv4, and IPv6; choose HTTP or HTTPS,
page cap, request delay, and timeout before running a tool.

### Assessment projects

Open **Projects** in the desktop app to save an authorized scope locally, then
import Nmap XML, OWASP ZAP JSON/XML reports, or OpenAPI 3.x / Swagger 2.0 JSON and
YAML contracts. Imports are parsed offline, capped at 25 MB, and do not run scans
or contact targets. Records are kept only when
their host exactly matches the saved scope or their IP falls within its declared
CIDR; off-scope records are counted and skipped. Nmap host/port inventory and
ZAP findings are combined in one project; duplicate findings are merged by
title, asset, endpoint, and parameter. Raw ZAP request/response evidence is not
copied into the project. Export a combined HTML report for findings, assets,
ports, import history, and source attribution.

API contracts add a route inventory with documented authentication, parameters,
request fields, response counts, and manual review cues for possible object-level
or property-level authorization gaps. Known out-of-scope servers are omitted;
templated or uncertain servers are marked for review. Imported ZAP alert paths can
be matched to documented routes. This is static triage: cues are not confirmed
vulnerabilities, and a missing alert-path match is not proof a route was untested.
External `$ref` documents are never fetched. YAML support is bundled in the
Windows desktop app; source users can install it with `python -m pip install PyYAML`.

Import two revisions of a contract, then choose **Compare API specs…**. The API
Diffs tab records added/removed routes, authentication and scheme changes, server
scope changes, request parameters/media types, request and response fields/types,
and response codes. It highlights new unauthenticated write routes, sensitive
field additions, weakened declared auth, and potentially breaking contract edits.
Comparisons are saved locally and included in the combined HTML report. If a
snapshot excluded off-scope routes or hit an inventory cap, one-sided routes are
labelled **Scope review** rather than definite additions/removals. External schema
references are not fetched; incomplete schemas receive a separate review cue.
Older saved API imports predate some response and OAuth-scope details; reimport
both source files in the current app for a complete comparison.

Global options: `--rate <sec>` (min delay between requests, default 0.5),
`--timeout <sec>`, `--insecure` (skip TLS verification for hosts with broken chains).

## Commands

### start - guided first assessment (recommended for new users)
```
pentoolkit start
```
Prompts for an authorized target, a page limit, and an HTML report path. It then
runs the same low-impact workflow as `assess`. It does not log in or submit forms.
`pentoolkit wizard` is an alias.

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
### Desktop incoming attack alerts

The Windows desktop app can watch a local IIS, Apache, or Nginx access log; a
Windows Defender Firewall `pfirewall.log`; or connect over OpenSSH to read new
lines from an authorized server log. Firewall mode watches dropped packets by
default and can optionally include allowed connections. It starts at the end of
the selected file and watches only new entries. The alert list supports source
and text filters. The **Correlated bursts** tab charts dropped packets over the
last 30 minutes and groups five or more drops from one source, protocol, and
destination port in a 60-second window. New bursts are batched into
rate-limited Windows taskbar notifications, which can be switched off.

Firewall logging may be disabled by default. To enable it, open **Windows
Defender Firewall with Advanced Security → Properties → active profile →
Logging → Customize**, then turn on **Log dropped packets**. Optionally enable
successful connections. The default log path is
`%WINDIR%\System32\LogFiles\Firewall\pfirewall.log`; choose a custom path if
your account cannot read it. pentoolkit only reads the file and does not change
firewall settings. See Microsoft's [firewall logging guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging).

Remote mode uses key/agent authentication, strict known-host checking, and a
read-only `tail -F`; it does not open a shell or save credentials. Web-log alerts
discard raw lines and source IPs. Firewall addresses are shown in the bounded
in-memory alert list and are never written by the monitor. All alerts are
heuristic indicators for review, not proof of compromise.

### defend - offline network/DNS log analysis

```
pentoolkit defend network-events.csv
pentoolkit defend network-events.csv --format json --out indicators.json
```
Reads a local CSV only. It flags regularly timed connections (at least six
events, 10-second to 1-hour median intervals, low interval jitter) and
unusually long or high-entropy DNS names. These are heuristics for investigation,
not evidence that a machine is compromised. It does not contact any host or
execute data from the log.

The input needs a header with timestamp/time and source_ip/src_ip. Optional
columns include destination_ip/dst_ip, destination_port/dst_port, protocol, and
dns_query/query. A synthetic input file is included at
`pentoolkit/examples/network-events.csv`.

### discover - Nmap live-host discovery

```
pentoolkit discover 192.168.1.0/24 --confirm-authorized
pentoolkit ports 192.168.1.10 --ports 22,80,443 --confirm-authorized
```
Uses a separately installed Nmap with `-sn` (host discovery only), `-n`, and
XML output. It accepts one explicit IPv4/IPv6 subnet of at most 256 addresses;
it does not perform a port scan. The desktop Toolbox has the same action and
asks for a second confirmation before sending probes. Install Nmap separately
from https://nmap.org/download/; pentoolkit does not bundle it.

`ports` is a separate, explicitly authorized TCP connect check on one host. It
accepts 1-100 individual port numbers and rejects ranges, subnets, all-port
scans, service/version probing, and scripts. Both Nmap actions prompt for
authorization in the desktop app; the CLI requires `--confirm-authorized`.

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
| `gui.py`             | Windows desktop dashboard and tool controls |
| `logmonitor.py`      | web-log indicators and Windows Firewall W3C log parsing |
| `correlation.py`     | bounded 60-second firewall drop correlation and 30-minute activity counts |
| `windows_notify.py`  | optional Windows taskbar notifications for new monitor alerts |
| `discovery.py`       | optional small-subnet Nmap host discovery (no port scan) |
| `defense.py`         | offline periodic-connection and DNS log heuristics |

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
