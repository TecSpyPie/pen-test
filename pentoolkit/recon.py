"""Passive / low-impact reconnaissance.

- DNS resolution (A / AAAA via stdlib; MX/TXT/NS/CNAME if dnspython is present)
- Subdomain discovery from certificate transparency (crt.sh)
- HTTP fingerprinting (status, server, powered-by, title, redirects)
- TLS certificate inspection (subject, issuer, SANs, validity window)

All of this observes the target; none of it changes anything.
"""
from __future__ import annotations

import ssl
import json
import socket
import datetime
import urllib.request
from urllib.parse import urlparse
from typing import Optional

from .http import HttpClient


def resolve_dns(host: str) -> dict:
    """Resolve A/AAAA via stdlib; richer records if dnspython is installed."""
    out: dict = {"host": host, "A": [], "AAAA": [], "records": {}}
    try:
        for info in socket.getaddrinfo(host, None):
            family, _, _, _, sockaddr = info
            ip = sockaddr[0]
            if family == socket.AF_INET and ip not in out["A"]:
                out["A"].append(ip)
            elif family == socket.AF_INET6 and ip not in out["AAAA"]:
                out["AAAA"].append(ip)
    except socket.gaierror as e:
        out["error"] = str(e)

    try:
        import dns.resolver  # type: ignore
        for rtype in ("MX", "TXT", "NS", "CNAME", "SOA"):
            try:
                answers = dns.resolver.resolve(host, rtype)
                out["records"][rtype] = [r.to_text() for r in answers]
            except Exception:
                pass
    except ImportError:
        out["records"]["_note"] = "install dnspython for MX/TXT/NS/CNAME records"
    return out


def crt_sh_subdomains(domain: str, client: Optional[HttpClient] = None) -> dict:
    """Pull certificate-transparency names for a domain from crt.sh."""
    client = client or HttpClient()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    resp = client.get(url)
    result = {"domain": domain, "source": "crt.sh", "subdomains": []}
    if resp.error or resp.status != 200:
        result["error"] = resp.error or f"HTTP {resp.status}"
        return result
    try:
        data = json.loads(resp.text)
    except json.JSONDecodeError:
        result["error"] = "could not parse crt.sh response"
        return result
    names = set()
    for entry in data:
        for field_name in ("common_name", "name_value"):
            val = entry.get(field_name, "")
            for name in val.split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and name:
                    names.add(name)
    result["subdomains"] = sorted(names)
    return result


def http_fingerprint(url: str, client: Optional[HttpClient] = None) -> dict:
    """Observe HTTP response surface for a URL."""
    client = client or HttpClient()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    resp = client.get(url)
    fp = {
        "url": url, "final_url": resp.url, "status": resp.status,
        "elapsed_ms": round(resp.elapsed * 1000, 1), "size": resp.size,
    }
    if resp.error:
        fp["error"] = resp.error
        return fp
    interesting = ("Server", "X-Powered-By", "Via", "X-AspNet-Version",
                   "X-Generator", "Content-Type", "Set-Cookie", "Location")
    fp["headers"] = {h: resp.headers[h] for h in interesting if h in resp.headers}
    if "Set-Cookie" in fp["headers"]:
        fp["headers"]["Set-Cookie"] = _redact_cookie(fp["headers"]["Set-Cookie"])
    fp["title"] = _extract_title(resp.text)
    return fp


def _redact_cookie(set_cookie: str) -> str:
    """Keep the cookie name and attributes; never retain the value."""
    out = []
    for cookie in set_cookie.split("\n"):
        name, _, rest = cookie.partition("=")
        attrs = rest.split(";", 1)[1] if ";" in rest else ""
        sep = ";" if attrs else ""
        out.append(f"{name.strip()}=[REDACTED_COOKIE]{sep}{attrs}")
    return "\n".join(out)


def tls_info(host: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Inspect the presented TLS certificate (no verification needed to read it)."""
    out: dict = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                out["protocol"] = ssock.version()
                out["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
    except (socket.timeout, socket.gaierror, ssl.SSLError, OSError) as e:
        out["error"] = str(e)
        return out

    # getpeercert() with CERT_NONE returns {} on some builds; try binary form.
    if not cert:
        try:
            der = ssl.get_server_certificate((host, port)).encode()
            out["note"] = "certificate fields unavailable without verification on this build"
            return out
        except Exception:
            return out

    out["subject"] = _rdn(cert.get("subject"))
    out["issuer"] = _rdn(cert.get("issuer"))
    out["not_before"] = cert.get("notBefore")
    out["not_after"] = cert.get("notAfter")
    out["san"] = [v for (k, v) in cert.get("subjectAltName", ()) if k == "DNS"]
    out["expired"] = _is_expired(cert.get("notAfter"))
    return out


def _rdn(rdns) -> dict:
    result = {}
    for rdn in (rdns or ()):
        for key, value in rdn:
            result[key] = value
    return result


def _is_expired(not_after: Optional[str]) -> Optional[bool]:
    if not not_after:
        return None
    try:
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        return exp < datetime.datetime.utcnow()
    except ValueError:
        return None


def _extract_title(html: str) -> Optional[str]:
    low = html.lower()
    i = low.find("<title")
    if i == -1:
        return None
    j = low.find(">", i)
    k = low.find("</title>", j)
    if j == -1 or k == -1:
        return None
    return html[j + 1:k].strip()[:200] or None
