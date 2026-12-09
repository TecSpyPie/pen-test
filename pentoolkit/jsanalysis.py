"""Static analysis of in-scope JavaScript.

For each JS asset: record URL, SHA-256, size, and content-type; extract
endpoint-looking strings; and flag accidental-secret *indicators*. Secret values
are never stored or echoed - only the type, the asset, and a masked marker. This
is static reading only; nothing found is ever used.
"""
from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlsplit

from .http import HttpClient

# Endpoint-ish strings inside JS.
_ENDPOINT_RES = [
    re.compile(r"""["'`](/[A-Za-z0-9_\-./]{2,}(?:\?[^"'`]*)?)["'`]"""),
    re.compile(r"""\b(?:fetch|axios\.\w+|\.open)\(\s*["'`]([^"'`]+)["'`]"""),
    re.compile(r"""["'`](https?://[A-Za-z0-9.\-]+/[^"'`\s]{0,120})["'`]"""),
]

# Secret indicators. Each: (type, regex). We report only that it matched.
_SECRET_RES = [
    ("aws-access-key-id",  re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google-api-key",     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack-token",        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("github-token",       re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("jwt",                re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private-key-block",  re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("generic-secret-assign", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`][^"'`]{8,}["'`]""")),
]

# Things that look like endpoints but aren't worth reporting.
_NOISE = re.compile(r"\.(png|jpe?g|gif|svg|webp|css|woff2?|ttf|eot|ico|map)(\?|$)", re.I)


@dataclass
class JsAsset:
    url: str
    status: int
    size: int
    sha256: str
    content_type: str
    endpoints: List[str] = field(default_factory=list)
    secret_indicators: List[dict] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if v not in (None, [], "")}


def _looks_like_endpoint(s: str) -> bool:
    if _NOISE.search(s):
        return False
    if s.startswith("http"):
        return True
    return s.count("/") >= 1 and len(s) >= 3


def analyze_js(url: str, client: Optional[HttpClient] = None) -> JsAsset:
    client = client or HttpClient()
    resp = client.get(url)
    if resp.error:
        return JsAsset(url=url, status=0, size=0, sha256="", content_type="",
                       error=resp.error)
    body = resp.text
    asset = JsAsset(
        url=url, status=resp.status, size=resp.size,
        sha256=hashlib.sha256(resp.body).hexdigest(),
        content_type=(resp.headers.get("Content-Type", "") if resp.headers else ""),
    )

    found = set()
    for rx in _ENDPOINT_RES:
        for m in rx.findall(body):
            cand = m if isinstance(m, str) else m[0]
            cand = cand.strip()
            if cand and _looks_like_endpoint(cand):
                found.add(cand)
    asset.endpoints = sorted(found)[:200]

    for stype, rx in _SECRET_RES:
        if rx.search(body):
            n = len(rx.findall(body))
            asset.secret_indicators.append({
                "type": stype, "count": n, "value": "[REDACTED_SECRET]",
            })
    return asset


def analyze_js_assets(urls: List[str], client: Optional[HttpClient] = None) -> dict:
    client = client or HttpClient()
    assets = [analyze_js(u, client) for u in urls]
    return {
        "count": len(assets),
        "with_secrets": sum(1 for a in assets if a.secret_indicators),
        "assets": [a.to_dict() for a in assets],
    }


def js_urls_from_crawl(crawl_result) -> List[str]:
    """Pick out same-origin .js assets discovered during a crawl."""
    origin = urlsplit(crawl_result.start).netloc
    out = []
    for link in crawl_result.links:
        parts = urlsplit(link)
        path = parts.path.lower()
        if parts.netloc == origin and (path.endswith(".js") or ".js?" in link.lower()):
            out.append(link)
    return sorted(set(out))
