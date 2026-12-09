"""Non-destructive security checks.

Per-URL checks read a single response; site checks fan out over crawl output.
Nothing here sends payloads, submits forms, changes state, or bypasses a
control. Open-redirect handling is OBSERVATION only: it flags parameters that
look like redirect sinks; it does not attempt the redirect.
"""
from __future__ import annotations

import re
from typing import List, Optional, Iterable
from urllib.parse import urlparse, urlsplit, parse_qs

from .http import HttpClient
from .report import Finding

_SECURITY_HEADERS = {
    "strict-transport-security": ("Medium", "HSTS not set; connections can be downgraded to HTTP."),
    "content-security-policy": ("Medium", "No CSP; reduces defense against XSS and injection."),
    "x-content-type-options": ("Low", "Missing nosniff; browsers may MIME-sniff responses."),
    "x-frame-options": ("Low", "No anti-framing header (clickjacking defense-in-depth)."),
    "referrer-policy": ("Low", "No referrer policy; URLs may leak to third parties."),
    "permissions-policy": ("Informational", "No Permissions-Policy to constrain browser features."),
}

REDIRECT_PARAMS = {
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "url", "next",
    "return", "returnurl", "return_url", "dest", "destination", "continue",
    "goto", "target", "redir", "forward", "callback", "rurl",
}

_UNSAFE_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}
_MIXED_RE = re.compile(r'(?:src|href)\s*=\s*["\'](http://[^"\']+)["\']', re.I)


class _Counter:
    def __init__(self):
        self.n = 0

    def next(self) -> str:
        self.n += 1
        return f"SCAN-{self.n:03d}"


def scan_url(url: str, client: Optional[HttpClient] = None,
             counter: Optional[_Counter] = None) -> List[Finding]:
    client = client or HttpClient()
    counter = counter or _Counter()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    resp = client.get(url)
    findings: List[Finding] = []

    if resp.error:
        findings.append(Finding(
            id=counter.next(), title="Target unreachable", severity="Informational",
            confidence="Confirmed", asset=urlparse(url).netloc, endpoint=url,
            category="connectivity", summary=f"Request failed: {resp.error}"))
        return findings

    host = urlparse(resp.url).netloc
    is_https = urlsplit(resp.url).scheme == "https"
    lower = {k.lower(): v for k, v in resp.headers.items()}

    # --- missing security headers ----------------------------------------
    for header, (sev, why) in _SECURITY_HEADERS.items():
        if header == "strict-transport-security" and not is_https:
            continue
        if header not in lower:
            findings.append(Finding(
                id=counter.next(), title=f"Missing header: {header}", severity=sev,
                confidence="Confirmed", asset=host, endpoint=resp.url,
                category="security-headers", summary=why,
                evidence=f"Response to GET {resp.url} did not include '{header}'.",
                remediation=f"Set the '{header}' response header."))

    # --- cookie attributes -----------------------------------------------
    for cookie in _all_set_cookie(resp.headers):
        attrs = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        missing = [a for a in ("secure", "httponly") if a not in attrs]
        if "samesite" not in attrs:
            missing.append("samesite")
        if missing:
            findings.append(Finding(
                id=counter.next(), title=f"Cookie '{name}' missing {', '.join(missing)}",
                severity="Low", confidence="Confirmed", asset=host, endpoint=resp.url,
                category="cookies",
                summary="Cookie lacks recommended protective attributes.",
                evidence=f"Set-Cookie: {name}=[REDACTED_COOKIE]; missing {', '.join(missing)}",
                remediation="Add Secure, HttpOnly, and SameSite attributes as appropriate."))

    # --- permissive CORS -------------------------------------------------
    acao = lower.get("access-control-allow-origin")
    if acao == "*":
        creds = lower.get("access-control-allow-credentials", "").lower() == "true"
        findings.append(Finding(
            id=counter.next(), title="Permissive CORS policy",
            severity="Medium" if creds else "Low",
            confidence="Confirmed" if not creds else "Strong indication",
            asset=host, endpoint=resp.url, category="cors",
            summary="Access-Control-Allow-Origin is a wildcard."
                    + (" Combined with credentials this is dangerous." if creds else ""),
            evidence="Access-Control-Allow-Origin: *"
                     + (" / Access-Control-Allow-Credentials: true" if creds else ""),
            remediation="Reflect an explicit allow-list of trusted origins; never pair '*' with credentials."))

    # --- directory listing -----------------------------------------------
    body = resp.text
    if "index of /" in body.lower() and "<title>index of" in body.lower():
        findings.append(Finding(
            id=counter.next(), title="Directory listing enabled", severity="Medium",
            confidence="Strong indication", asset=host, endpoint=resp.url,
            category="exposure",
            summary="Server appears to render an auto-index directory listing.",
            evidence="Response body contains 'Index of /'.",
            remediation="Disable automatic directory indexing."))

    # --- server banner disclosure ----------------------------------------
    server = lower.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(Finding(
            id=counter.next(), title="Server version disclosed", severity="Informational",
            confidence="Confirmed", asset=host, endpoint=resp.url,
            category="info-disclosure",
            summary="Server header reveals software and version.",
            evidence=f"Server: {server}",
            remediation="Suppress or genericize the Server header."))

    # --- mixed content ----------------------------------------------------
    if is_https:
        mixed = sorted(set(_MIXED_RE.findall(body)))[:10]
        if mixed:
            findings.append(Finding(
                id=counter.next(), title="Mixed content on HTTPS page", severity="Low",
                confidence="Confirmed", asset=host, endpoint=resp.url,
                category="mixed-content",
                summary="HTTPS page references resources over plain HTTP.",
                evidence="\n".join(mixed),
                remediation="Serve all subresources over HTTPS (or protocol-relative)."))

    # --- unsafe HTTP methods (OPTIONS is low-impact) ---------------------
    opt = client.request(resp.url, method="OPTIONS")
    allow = (opt.headers.get("Allow") or opt.headers.get("allow") or "") if opt.headers else ""
    unsafe = sorted({m.strip().upper() for m in allow.split(",")} & _UNSAFE_METHODS)
    if unsafe:
        findings.append(Finding(
            id=counter.next(), title=f"Unsafe HTTP methods advertised: {', '.join(unsafe)}",
            severity="Low", confidence="Strong indication", asset=host, endpoint=resp.url,
            category="http-methods",
            summary="Server's Allow header advertises state-changing or risky methods.",
            evidence=f"OPTIONS {resp.url} -> Allow: {allow}",
            remediation="Disable methods the application does not require."))

    return findings


def scan_redirect_params(urls: Iterable[str],
                         counter: Optional[_Counter] = None) -> List[Finding]:
    """OBSERVATION: flag URLs whose query carries a redirect-like parameter."""
    counter = counter or _Counter()
    findings: List[Finding] = []
    seen = set()
    for url in urls:
        q = parse_qs(urlsplit(url).query)
        for param in q:
            if param.lower() in REDIRECT_PARAMS:
                key = (urlsplit(url).path, param.lower())
                if key in seen:
                    continue
                seen.add(key)
                host = urlsplit(url).netloc
                findings.append(Finding(
                    id=counter.next(),
                    title=f"Possible open-redirect parameter: {param}",
                    severity="Low", confidence="Possible", asset=host,
                    endpoint=url.split("?")[0], parameter=param,
                    category="open-redirect",
                    summary="A parameter named like a redirect sink was observed. "
                            "Not validated - testing the redirect is intrusive (Tier 2).",
                    evidence=f"{param} present in query of {url.split('?')[0]}",
                    remediation="Validate redirect targets against an allow-list."))
    return findings


def scan_site(start_url: str, client: Optional[HttpClient] = None,
              crawl_pages: int = 30) -> List[Finding]:
    """Crawl, then run the whole non-destructive battery over the result."""
    from .crawler import Crawler
    client = client or HttpClient()
    counter = _Counter()
    crawler = Crawler(client=client, max_pages=crawl_pages)
    result = crawler.crawl(start_url)
    findings = scan_url(result.start, client, counter)
    all_urls = {result.start} | result.links | {f.action for f in result.forms}
    findings += scan_redirect_params(all_urls, counter)
    return findings, result


def _all_set_cookie(headers: dict) -> List[str]:
    raw = headers.get("Set-Cookie") or headers.get("set-cookie")
    if not raw:
        return []
    return [raw] if "\n" not in raw else raw.split("\n")
