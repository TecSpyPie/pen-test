"""Offline test suite for pentoolkit. No network: a FakeClient stands in.

Run:  python -m pytest pentoolkit/tests        (or)  python pentoolkit/tests/test_pentoolkit.py
"""
from __future__ import annotations

import gzip
import json
import tempfile
from pathlib import Path

from pentoolkit.http import Response, _decode_body
from pentoolkit import ctf
from pentoolkit import params as P
from pentoolkit import jsanalysis as J
from pentoolkit import recon
from pentoolkit import scanner
from pentoolkit.crawler import _HtmlExtractor, Crawler, CrawlResult, Form
from pentoolkit.report import Report, Finding, SEVERITIES
from pentoolkit.prioritize import score_finding, prioritize, priority_summary


# --------------------------------------------------------------------------
# A tiny in-memory HTTP client matching the HttpClient surface scanner/crawler use.
# --------------------------------------------------------------------------
class FakeClient:
    user_agent = "pentoolkit-test"

    def __init__(self, pages=None, options_allow=""):
        self.pages = pages or {}          # url -> (status, headers, body:str)
        self.options_allow = options_allow

    def _resp(self, url, method):
        if method == "OPTIONS":
            return Response(url, 200, {"Allow": self.options_allow}, b"", 0.0)
        status, headers, body = self.pages.get(url, (404, {}, ""))
        return Response(url, status, headers, body.encode(), 0.0)

    def get(self, url, **kw):
        return self._resp(url, "GET")

    def head(self, url, **kw):
        return self._resp(url, "HEAD")

    def request(self, url, method="GET", **kw):
        return self._resp(url, method)


# ---- ctf -----------------------------------------------------------------
def test_ctf_roundtrips():
    for scheme in ("base64", "base32", "hex", "url", "rot13", "binary"):
        enc = ctf.encode(scheme, "Hello, World! 123")
        assert ctf.decode(scheme, enc) == "Hello, World! 123"


def test_ctf_hash_and_identify():
    assert ctf.hash_text("md5", "password") == "5f4dcc3b5aa765d61d8327deb882cf99"
    assert "MD5" in ctf.identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
    assert ctf.identify_hash("$2b$12$" + "a" * 22) == ["bcrypt"]
    assert "SHA-256" in ctf.identify_hash("a" * 64)


# ---- http ----------------------------------------------------------------
def test_decode_body_gzip():
    raw = gzip.compress(b"hello gzip")
    assert _decode_body(raw, "gzip") == b"hello gzip"
    assert _decode_body(b"plain", "") == b"plain"


# ---- report + prioritize -------------------------------------------------
def test_finding_validation():
    try:
        Finding(id="X", title="bad", severity="Nope")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError on bad severity")


def test_report_json_roundtrip_and_html():
    fs = [Finding(id="A", title="Crit", severity="Critical", confidence="Confirmed",
                  category="exposure", endpoint="https://t/admin"),
          Finding(id="B", title="Low", severity="Low", confidence="Confirmed",
                  category="security-headers")]
    rep = Report(target="t", findings=fs)
    data = json.loads(rep.to_json())
    assert data["counts"]["Critical"] == 1
    assert "<html" in rep.to_html()
    assert "# Security Assessment Report" in rep.to_markdown()


def test_prioritize_buckets():
    crit = Finding(id="A", title="x", severity="Critical", confidence="Confirmed", category="exposure")
    info = Finding(id="B", title="y", severity="Informational", confidence="Confirmed", category="info-disclosure")
    assert score_finding(crit)[1] == "P0"
    assert score_finding(info)[1] == "P4"
    ranked = prioritize([info, crit])
    assert ranked[0].id == "A"            # worst first
    assert priority_summary(ranked)["P0"] == 1


# ---- params --------------------------------------------------------------
def test_param_classification():
    assert P.classify("user_id") == "identifier"
    assert P.classify("redirect_uri") == "url-redirect"
    assert P.classify("csrf_token") == "auth-session"
    assert P.classify("q") == "search-filter"
    assert P.classify("page") == "pagination"
    assert P.classify("wibble") == "unknown"


def test_param_mine():
    cr = CrawlResult(start="https://app.t/")
    cr.links = {"https://app.t/p?user_id=5&q=hi"}
    cr.forms = [Form(action="https://app.t/login", method="POST",
                     inputs=["username", "password"])]
    mined = P.mine(cr)
    assert mined["total"] >= 4
    classes = mined["by_classification"]
    assert "identifier" in classes and "auth-session" in classes
    # value never leaks
    blob = json.dumps(mined)
    assert "[REDACTED]" in blob


# ---- js analysis ---------------------------------------------------------
def test_js_analysis_endpoints_and_secrets():
    js = ('const A="/api/v1/users"; fetch("/api/v1/orders");'
          'var k="AKIAIOSFODNN7EXAMPLE"; const c={api_key:"sk_live_abcdef012345"};')
    fc = FakeClient(pages={"https://s/app.js": (200, {"Content-Type": "application/javascript"}, js)})
    out = J.analyze_js_assets(["https://s/app.js"], fc)
    asset = out["assets"][0]
    assert "/api/v1/users" in asset["endpoints"]
    types = {s["type"] for s in asset["secret_indicators"]}
    assert "aws-access-key-id" in types
    # secret value is redacted, never the raw key
    assert "AKIA" not in json.dumps(out)
    assert out["with_secrets"] == 1


# ---- crawler -------------------------------------------------------------
def test_html_extractor():
    ex = _HtmlExtractor()
    ex.feed('<a href="/a">x</a><script src="/app.js"></script>'
            '<form action="/login" method="post"><input name="u"><input name="p"></form>')
    assert "/a" in ex.links and "/app.js" in ex.links
    assert len(ex.forms) == 1 and ex.forms[0].inputs == ["u", "p"]


def test_crawler_same_origin_and_robots():
    pages = {
        "https://site.t/robots.txt": (200, {}, "User-agent: *\nDisallow: /secret\n"),
        "https://site.t/": (200, {"Content-Type": "text/html"},
                            '<a href="/a">a</a><a href="/secret">s</a>'
                            '<a href="https://other.t/x">ext</a>'),
        "https://site.t/a": (200, {"Content-Type": "text/html"}, "<p>leaf</p>"),
    }
    fc = FakeClient(pages=pages)
    cr = Crawler(client=fc, max_pages=10, max_depth=2).crawl("https://site.t/")
    urls = {p.url for p in cr.pages}
    assert "https://site.t/" in urls
    assert "https://site.t/a" in urls
    assert "https://site.t/secret" not in urls         # robots-disallowed
    assert "https://other.t/x" in cr.out_of_scope        # off-origin not crawled


# ---- scanner -------------------------------------------------------------
def test_scanner_headers_cookies_methods():
    page = (200,
            {"Content-Type": "text/html",
             "Set-Cookie": "sid=abc123",            # missing Secure/HttpOnly/SameSite
             "Access-Control-Allow-Origin": "*"},
            "<html><body>hi</body></html>")
    fc = FakeClient(pages={"https://site.t/": page}, options_allow="GET, POST, PUT, DELETE")
    findings = scanner.scan_url("https://site.t/", fc)
    cats = {f.category for f in findings}
    assert "security-headers" in cats
    assert "cookies" in cats
    assert "cors" in cats
    assert "http-methods" in cats
    # cookie value never retained in evidence
    for f in findings:
        assert "abc123" not in f.evidence


def test_scanner_redirect_param_observation():
    urls = ["https://s/go?next=/x", "https://s/ok?q=1"]
    fs = scanner.scan_redirect_params(urls)
    assert len(fs) == 1 and fs[0].parameter == "next"


# ---- recon helpers -------------------------------------------------------
def test_recon_title_and_cookie_redaction():
    assert recon._extract_title("<html><title> Hi </title></html>") == "Hi"
    red = recon._redact_cookie("sid=secretvalue; Path=/; HttpOnly")
    assert "secretvalue" not in red and "[REDACTED_COOKIE]" in red


# ---- zimzilla export -----------------------------------------------------
def test_zimzilla_fallback_slug_and_export(monkeypatch=None):
    from pentoolkit import zimzilla_export as Z
    assert Z._fallback_slug("https://www.ex.com/path?x=1") == "www.ex.com"
    with tempfile.TemporaryDirectory() as d:
        import os
        os.environ["ZIMZILLA_HOME"] = d
        # force fallback path even if zimzilla is importable
        rep = Report(target="ex.com", findings=[Finding(id="A", title="t",
                     severity="Low", confidence="Confirmed", category="exposure")])
        info = Z.export_to_zimzilla(rep, "ex.com")
        assert Path(info["markdown"]).exists()
        assert Path(info["json"]).exists()


# ---- assess orchestrator -------------------------------------------------
def test_assess_offline():
    from pentoolkit import assess as A
    from pentoolkit import recon as R
    orig_dns, orig_tls = R.resolve_dns, R.tls_info
    R.resolve_dns = lambda host: {"host": host, "A": ["203.0.113.1"], "AAAA": [], "records": {}}
    R.tls_info = lambda host, *a, **k: {"host": host, "protocol": "TLSv1.3", "cipher": "X"}
    try:
        pages = {
            "https://site.t/robots.txt": (200, {}, ""),
            "https://site.t/": (200, {"Content-Type": "text/html", "Set-Cookie": "sid=x"},
                '<a href="/a?user_id=1">a</a>'
                '<form action="/login" method="post"><input name="password"></form>'),
            "https://site.t/a": (200, {"Content-Type": "text/html"}, "<p>leaf</p>"),
        }
        fc = FakeClient(pages=pages, options_allow="GET")
        a = A.run_assessment("https://site.t/", fc, crawl_pages=10, analyze_js=False)
        assert a["crawl"]["pages"] >= 1
        assert a["parameters"]["total"] >= 1
        assert a["recon"]["dns"]["A"] == ["203.0.113.1"]
        doc = A.render_html(a)
        assert "Appendix: Inventory" in doc
        assert "Security Assessment Report" in doc
        assert "203.0.113.1" in doc
    finally:
        R.resolve_dns, R.tls_info = orig_dns, orig_tls


# ---- fallback runner -----------------------------------------------------
def _run_all():
    import inspect, sys
    mod = sys.modules[__name__]
    tests = [(n, f) for n, f in vars(mod).items() if n.startswith("test_") and callable(f)]
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except Exception as e:
            print(f"FAIL {name}: {e!r}")
    print(f"\n{passed}/{len(tests)} passed")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    import sys
    sys.exit(_run_all())
