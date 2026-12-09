"""One-shot assessment: recon -> crawl -> scan -> params -> js -> prioritized report.

Chains the read-only / low-impact phases into a single run and produces one
consolidated HTML (findings + inventory appendix). Nothing here is intrusive.
"""
from __future__ import annotations

import html
import datetime
from typing import Optional

from .http import HttpClient
from . import recon as recon_mod
from . import scanner as scanner_mod
from . import params as params_mod
from . import jsanalysis as js_mod
from .report import Report
from .prioritize import prioritize, priority_summary, format_queue


def run_assessment(target: str, client: Optional[HttpClient] = None,
                   crawl_pages: int = 30, analyze_js: bool = True) -> dict:
    client = client or HttpClient()
    host = target.replace("https://", "").replace("http://", "").split("/")[0]

    recon_data = {
        "dns": recon_mod.resolve_dns(host),
        "http": recon_mod.http_fingerprint(target, client),
        "tls": recon_mod.tls_info(host),
    }

    findings, crawl = scanner_mod.scan_site(target, client, crawl_pages)
    prioritize(findings)
    report = Report(target=target, findings=findings)

    params = params_mod.mine(crawl)

    js = {"count": 0, "with_secrets": 0, "assets": []}
    if analyze_js:
        js_urls = js_mod.js_urls_from_crawl(crawl)
        if js_urls:
            js = js_mod.analyze_js_assets(js_urls, client)

    return {
        "target": target,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "recon": recon_data,
        "crawl": crawl.to_dict()["counts"],
        "parameters": params,
        "javascript": js,
        "report": report,
        "priority_counts": priority_summary(findings),
    }


def render_html(assessment: dict) -> str:
    """Findings report (from Report) plus an inventory appendix."""
    report: Report = assessment["report"]
    base = report.to_html()
    appendix = _appendix_html(assessment)
    return base.replace("</body></html>", appendix + "</body></html>")


def _appendix_html(a: dict) -> str:
    e = html.escape
    recon = a["recon"]
    http = recon.get("http", {})
    tls = recon.get("tls", {})
    dns = recon.get("dns", {})

    rows = []
    rows.append(_kv("HTTP status", http.get("status")))
    rows.append(_kv("Server", (http.get("headers", {}) or {}).get("Server")))
    rows.append(_kv("Title", http.get("title")))
    rows.append(_kv("TLS", f"{tls.get('protocol','?')} / {tls.get('cipher','?')}"))
    rows.append(_kv("A records", ", ".join(dns.get("A", []))))
    rows.append(_kv("AAAA records", ", ".join(dns.get("AAAA", []))))
    recon_table = "".join(r for r in rows if r)

    crawl = a["crawl"]
    crawl_html = (f"<p>Pages: <strong>{crawl['pages']}</strong> &middot; "
                  f"Links: <strong>{crawl['links']}</strong> &middot; "
                  f"Forms: <strong>{crawl['forms']}</strong></p>")

    prm = a["parameters"]
    prm_rows = []
    for cls, items in prm.get("by_classification", {}).items():
        names = ", ".join(e(i["name"]) for i in items[:20])
        prm_rows.append(f"<tr><td>{e(cls)}</td><td>{len(items)}</td><td>{names}</td></tr>")
    prm_html = (f"<p>{prm.get('total', 0)} parameter(s)</p>"
                f"<table><tr><th>Class</th><th>#</th><th>Names</th></tr>"
                + "".join(prm_rows) + "</table>") if prm.get("total") else "<p>None observed.</p>"

    js = a["javascript"]
    js_rows = []
    for asset in js.get("assets", []):
        secrets = ", ".join(s["type"] for s in asset.get("secret_indicators", [])) or "-"
        js_rows.append(f"<tr><td>{e(asset.get('url',''))}</td>"
                       f"<td>{len(asset.get('endpoints', []))}</td>"
                       f"<td>{e(secrets)}</td></tr>")
    js_html = (f"<p>{js.get('count', 0)} asset(s), {js.get('with_secrets', 0)} with secret indicators</p>"
               f"<table><tr><th>Asset</th><th>Endpoints</th><th>Secret indicators</th></tr>"
               + "".join(js_rows) + "</table>") if js.get("count") else "<p>No same-origin JS analyzed.</p>"

    return (
        "<h2>Appendix: Inventory</h2>"
        "<h3>Recon</h3><table>" + recon_table + "</table>"
        "<h3>Crawl</h3>" + crawl_html +
        "<h3>Parameters</h3>" + prm_html +
        "<h3>JavaScript</h3>" + js_html
    )


def _kv(key: str, value) -> str:
    if value in (None, "", "? / ?"):
        return ""
    return f"<tr><td><strong>{html.escape(key)}</strong></td><td>{html.escape(str(value))}</td></tr>"


def text_summary(a: dict) -> str:
    report: Report = a["report"]
    lines = [f"Assessment of {a['target']}  ({a['created']})", ""]
    r = a["recon"]
    http = r.get("http", {})
    lines.append(f"  recon:  status {http.get('status','?')}, "
                 f"TLS {r.get('tls',{}).get('protocol','?')}, "
                 f"{len(r.get('dns',{}).get('A', []))} A record(s)")
    c = a["crawl"]
    lines.append(f"  crawl:  {c['pages']} pages, {c['links']} links, {c['forms']} forms")
    lines.append(f"  params: {a['parameters'].get('total', 0)}")
    lines.append(f"  js:     {a['javascript'].get('count', 0)} asset(s), "
                 f"{a['javascript'].get('with_secrets', 0)} with secret indicators")
    lines.append("")
    lines.append(format_queue(report.findings))
    return "\n".join(lines)
