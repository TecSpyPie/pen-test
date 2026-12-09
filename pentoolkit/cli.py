"""pentoolkit command-line interface.

Subcommands: start, assess, recon, crawl, scan, report, params, js, discover, defend, ctf.
Run `pentoolkit <cmd> -h` for details.
"""
from __future__ import annotations

import sys
import json
import argparse

from . import __version__
from .http import HttpClient
from . import recon as recon_mod
from . import discovery as discovery_mod
from . import defense as defense_mod
from . import scanner as scanner_mod
from . import ctf as ctf_mod
from .crawler import Crawler
from . import params as params_mod
from . import jsanalysis as js_mod
from .prioritize import prioritize, priority_summary, format_queue
from .report import Report, Finding


def _client(args) -> HttpClient:
    return HttpClient(rate_limit=args.rate, timeout=args.timeout,
                      verify_tls=not args.insecure)


def cmd_recon(args) -> int:
    client = _client(args)
    host = args.target.replace("https://", "").replace("http://", "").split("/")[0]
    out = {"target": args.target}
    if args.all or args.dns:
        out["dns"] = recon_mod.resolve_dns(host)
    if args.all or args.subdomains:
        out["subdomains"] = recon_mod.crt_sh_subdomains(host, client)
    if args.all or args.http:
        out["http"] = recon_mod.http_fingerprint(args.target, client)
    if args.all or args.tls:
        out["tls"] = recon_mod.tls_info(host)
    print(json.dumps(out, indent=2))
    return 0


def cmd_crawl(args) -> int:
    client = _client(args)
    crawler = Crawler(client=client, max_pages=args.max_pages,
                      max_depth=args.max_depth,
                      same_origin=not args.cross_origin,
                      respect_robots=not args.ignore_robots)
    result = crawler.crawl(args.target)
    print(json.dumps(result.to_dict(), indent=2))
    return 0


def cmd_scan(args) -> int:
    client = _client(args)
    crawl_result = None
    if args.site:
        findings, crawl_result = scanner_mod.scan_site(args.target, client, args.crawl_pages)
    else:
        findings = scanner_mod.scan_url(args.target, client)

    report = Report(target=args.target, findings=findings)
    if args.prioritize:
        prioritize(report.findings)

    if args.format == "json":
        print(report.to_json())
    elif args.format == "markdown":
        print(report.to_markdown())
    elif args.prioritize:
        print(format_queue(report.findings))
        if crawl_result:
            c = crawl_result.to_dict()["counts"]
            print(f"\n(crawled {c['pages']} pages, {c['links']} links, {c['forms']} forms)")
    else:
        counts = report.counts()
        print(f"Scan of {args.target} - {len(findings)} finding(s)")
        print("  " + "  ".join(f"{k}:{v}" for k, v in counts.items() if v))
        for f in report.sorted_findings():
            print(f"\n[{f.severity}] {f.id}: {f.title}")
            print(f"    {f.summary}")
            if f.evidence:
                print(f"    evidence: {f.evidence.splitlines()[0]}")

    if args.out:
        _write_report(report, args.out)
        print(f"\nwrote {args.out}", file=sys.stderr)
    if args.zimzilla:
        from .zimzilla_export import export_to_zimzilla
        info = export_to_zimzilla(report, args.target, prioritized=True)
        print(f"\nexported to ZimZilla campaign: {info['campaign_dir']}", file=sys.stderr)
        print(f"  {info['markdown']}", file=sys.stderr)
    return 0


def cmd_report(args) -> int:
    with open(args.input, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    report = Report(target=data.get("target", "unknown"))
    report.created = data.get("created", report.created)
    for item in data.get("findings", []):
        item.pop("rank", None)
        report.add(Finding(**item))
    if args.prioritize:
        prioritize(report.findings)
    _write_report(report, args.out)
    print(f"Wrote {args.out} ({len(report.findings)} findings)")
    return 0


def cmd_ctf(args) -> int:
    if args.action == "encode":
        print(ctf_mod.encode(args.scheme, args.value))
    elif args.action == "decode":
        print(ctf_mod.decode(args.scheme, args.value))
    elif args.action == "hash":
        print(ctf_mod.hash_text(args.scheme, args.value))
    elif args.action == "identify":
        print(", ".join(ctf_mod.identify_hash(args.value)))
    return 0


def cmd_assess(args) -> int:
    from . import assess as assess_mod
    client = _client(args)
    a = assess_mod.run_assessment(args.target, client,
                                  crawl_pages=args.crawl_pages,
                                  analyze_js=not args.no_js)
    if args.format == "json":
        out = {k: v for k, v in a.items() if k != "report"}
        out["findings"] = json.loads(a["report"].to_json())
        print(json.dumps(out, indent=2))
    else:
        print(assess_mod.text_summary(a))
    out_path = args.out or "assessment.html"
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(assess_mod.render_html(a))
    print(f"\nwrote {out_path}", file=sys.stderr)
    if args.zimzilla:
        from .zimzilla_export import export_to_zimzilla
        info = export_to_zimzilla(a["report"], args.target, prioritized=True)
        print(f"exported to ZimZilla campaign: {info['campaign_dir']}", file=sys.stderr)
    return 0


def cmd_start(args) -> int:
    """Guide a first-time user through a safe, read-only assessment."""
    if not sys.stdin.isatty():
        print("The guided setup needs an interactive terminal. Try: "
              "pentoolkit assess https://your-authorized-site.example "
              "--out assessment.html", file=sys.stderr)
        return 2

    print("\nPentoolkit guided assessment")
    print("This uses low-impact checks and does not log in or submit forms.")
    target = input("\nTarget URL or domain you own or are authorized to assess: ").strip()
    if not target:
        print("No target entered; nothing was run.", file=sys.stderr)
        return 2
    if not target.lower().startswith(("http://", "https://")):
        target = "https://" + target

    pages_text = input("Maximum pages to crawl [30]: ").strip()
    try:
        pages = int(pages_text) if pages_text else 30
    except ValueError:
        print("Enter a whole number for the page limit.", file=sys.stderr)
        return 2
    if not 1 <= pages <= 500:
        print("Page limit must be between 1 and 500.", file=sys.stderr)
        return 2

    out = input("HTML report path [assessment.html]: ").strip() or "assessment.html"
    confirmation = input("Confirm you have permission to assess this target [y/N]: ")
    if confirmation.strip().lower() not in {"y", "yes"}:
        print("Cancelled; no requests were made.")
        return 0

    args.target = target
    args.crawl_pages = pages
    args.no_js = False
    args.format = "text"
    args.out = out
    args.zimzilla = False
    return cmd_assess(args)


def cmd_params(args) -> int:
    client = _client(args)
    crawler = Crawler(client=client, max_pages=args.max_pages, max_depth=args.max_depth)
    result = crawler.crawl(args.target)
    out = {"target": args.target, "crawl_counts": result.to_dict()["counts"],
           "parameters": params_mod.mine(result)}
    print(json.dumps(out, indent=2))
    return 0


def cmd_js(args) -> int:
    client = _client(args)
    if args.target.lower().split("?")[0].endswith(".js"):
        u = args.target if args.target.startswith("http") else "https://" + args.target
        urls = [u]
    else:
        crawler = Crawler(client=client, max_pages=args.max_pages, max_depth=args.max_depth)
        result = crawler.crawl(args.target)
        urls = js_mod.js_urls_from_crawl(result)
    print(json.dumps(js_mod.analyze_js_assets(urls, client), indent=2))
    return 0


def cmd_discover(args) -> int:
    try:
        result = discovery_mod.discover_hosts(args.subnet, nmap_path=args.nmap)
    except (FileNotFoundError, RuntimeError, TimeoutError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_ports(args) -> int:
    try:
        result = discovery_mod.scan_tcp_ports(args.host, args.ports, nmap_path=args.nmap,
                                               timeout=args.nmap_timeout)
    except (FileNotFoundError, RuntimeError, TimeoutError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_defend(args) -> int:
    try:
        result = defense_mod.analyze_csv(args.input, max_rows=args.max_rows)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
        print(f"Wrote {args.out}", file=sys.stderr)
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"Offline analysis of {result['source_file']}")
        print(f"  rows read: {result['rows_read']}  skipped: {result['rows_skipped']}")
        print(f"  indicators: {result['indicator_count']}")
        for item in result["indicators"]:
            if item["type"] == "Possible periodic beaconing":
                detail = (f"{item['source_ip']} -> {item['destination_ip']}:{item['destination_port']} "
                          f"({item['events']} events, ~{item['typical_interval_seconds']}s interval)")
            else:
                detail = f"{item['source_ip']} queried {item['query']} ({item['events']} event(s))"
            print(f"  [{item['confidence']}] {item['type']}: {detail}")
        print(result["notice"])
    return 0


def _write_report(report: Report, path: str) -> None:
    if path.endswith(".html"):
        content = report.to_html()
    elif path.endswith(".json"):
        content = report.to_json()
    else:
        content = report.to_markdown()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def build_parser() -> argparse.ArgumentParser:
    examples = """Quick start:
  pentoolkit start
  pentoolkit assess https://your-authorized-site.example --out assessment.html
  pentoolkit scan https://your-authorized-site.example
  pentoolkit discover 192.168.1.0/24 --confirm-authorized
  pentoolkit ports 192.168.1.10 --ports 22,80,443 --confirm-authorized
  pentoolkit defend network-events.csv
  pentoolkit ctf encode base64 "hello"  (offline)

Use only on systems you own or have permission to assess. `start` guides you
through the recommended low-impact assessment and saves an HTML report."""
    p = argparse.ArgumentParser(
        prog="pentoolkit",
        description="Modular toolkit for authorized penetration testing.",
        epilog=examples,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"pentoolkit {__version__}")
    p.add_argument("--rate", type=float, default=0.5, help="min seconds between HTTP requests")
    p.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout (s)")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    sub = p.add_subparsers(dest="cmd")

    start = sub.add_parser("start", aliases=["wizard"],
                           help="guided first assessment (recommended)")
    start.set_defaults(func=cmd_start)

    r = sub.add_parser("recon", help="passive/low-impact reconnaissance")
    r.add_argument("target")
    r.add_argument("--all", action="store_true", help="run every recon check")
    r.add_argument("--dns", action="store_true")
    r.add_argument("--subdomains", action="store_true")
    r.add_argument("--http", action="store_true")
    r.add_argument("--tls", action="store_true")
    r.set_defaults(func=cmd_recon)

    cr = sub.add_parser("crawl", help="conservative same-origin crawl")
    cr.add_argument("target")
    cr.add_argument("--max-pages", type=int, default=50)
    cr.add_argument("--max-depth", type=int, default=2)
    cr.add_argument("--cross-origin", action="store_true", help="follow off-origin links too")
    cr.add_argument("--ignore-robots", action="store_true")
    cr.set_defaults(func=cmd_crawl)

    s = sub.add_parser("scan", help="non-destructive security checks")
    s.add_argument("target")
    s.add_argument("--site", action="store_true", help="crawl the site and scan the surface")
    s.add_argument("--crawl-pages", type=int, default=30, help="page cap when --site")
    s.add_argument("--prioritize", action="store_true", help="score + bucket findings (P0-P4)")
    s.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    s.add_argument("--out", help="also write a report file (.md/.html/.json)")
    s.add_argument("--zimzilla", action="store_true", help="export findings into the ZimZilla campaign")
    s.set_defaults(func=cmd_scan)

    rep = sub.add_parser("report", help="render a findings JSON file to md/html")
    rep.add_argument("input", help="findings JSON (as produced by `scan --format json`)")
    rep.add_argument("out", help="output path (.md / .html / .json)")
    rep.add_argument("--prioritize", action="store_true")
    rep.set_defaults(func=cmd_report)

    asmt = sub.add_parser("assess", help="recon+crawl+scan+params+js -> one report")
    asmt.add_argument("target")
    asmt.add_argument("--crawl-pages", type=int, default=30)
    asmt.add_argument("--no-js", action="store_true", help="skip JavaScript analysis")
    asmt.add_argument("--format", choices=["text", "json"], default="text")
    asmt.add_argument("--out", help="HTML report path (default assessment.html)")
    asmt.add_argument("--zimzilla", action="store_true")
    asmt.set_defaults(func=cmd_assess)

    pm = sub.add_parser("params", help="mine + classify parameters from a crawl")
    pm.add_argument("target")
    pm.add_argument("--max-pages", type=int, default=40)
    pm.add_argument("--max-depth", type=int, default=2)
    pm.set_defaults(func=cmd_params)

    js = sub.add_parser("js", help="static analysis of in-scope JavaScript")
    js.add_argument("target", help="a site to crawl for .js, or a direct .js URL")
    js.add_argument("--max-pages", type=int, default=40)
    js.add_argument("--max-depth", type=int, default=2)
    js.set_defaults(func=cmd_js)

    net = sub.add_parser("discover", help="Nmap host discovery on one small authorized subnet")
    net.add_argument("subnet", help="explicit IPv4/IPv6 CIDR, maximum 256 addresses")
    net.add_argument("--nmap", help="path to a separately installed nmap executable")
    net.add_argument("--confirm-authorized", action="store_true", required=True,
                     help="confirm you own or are authorized to probe this subnet")
    net.set_defaults(func=cmd_discover)

    ports = sub.add_parser("ports", help="limited TCP port scan on one authorized host")
    ports.add_argument("host", help="one hostname or IP address; CIDR ranges are rejected")
    ports.add_argument("--ports", required=True,
                       help="1-100 explicit TCP port numbers, e.g. 22,80,443 (no ranges)")
    ports.add_argument("--nmap", help="path to a separately installed nmap executable")
    ports.add_argument("--nmap-timeout", type=float, default=180.0)
    ports.add_argument("--confirm-authorized", action="store_true", required=True,
                       help="confirm you own or are authorized to scan this host")
    ports.set_defaults(func=cmd_ports)

    defend = sub.add_parser("defend", help="offline beaconing/DNS indicators from a CSV log")
    defend.add_argument("input", help="local CSV with timestamp and source_ip columns")
    defend.add_argument("--format", choices=("text", "json"), default="text")
    defend.add_argument("--out", help="also save JSON indicators to this path")
    defend.add_argument("--max-rows", type=int, default=defense_mod.MAX_ROWS,
                        help=f"maximum rows to read (default {defense_mod.MAX_ROWS})")
    defend.set_defaults(func=cmd_defend)

    c = sub.add_parser("ctf", help="encoders, hashing, hash identification")
    c.add_argument("action", choices=["encode", "decode", "hash", "identify"])
    c.add_argument("scheme", nargs="?", default="",
                   help="base64|base32|hex|url|rot13|binary, or a hash algo")
    c.add_argument("value")
    c.set_defaults(func=cmd_ctf)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd is None:
        print("Welcome to pentoolkit. Start with the guided assessment:\n")
        parser.print_help()
        return 0
    if args.cmd == "recon" and not any([args.all, args.dns, args.subdomains,
                                         args.http, args.tls]):
        args.all = True
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
