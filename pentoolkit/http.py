"""Shared, polite HTTP client built on the standard library only.

Rate-limited, sets a clear User-Agent, follows a bounded number of redirects,
and never raises on non-2xx so callers can inspect error responses. On Windows
it loads the system root store so TLS verification works out of the box.
"""
from __future__ import annotations

import os
import sys
import ssl
import time
import gzip
import zlib
import socket
import urllib.request
import urllib.error
from urllib.parse import urljoin
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_UA = "pentoolkit/0.1 (+authorized-testing)"


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: bytes
    elapsed: float
    error: Optional[str] = None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def size(self) -> int:
        return len(self.body)


@dataclass
class HttpClient:
    user_agent: str = DEFAULT_UA
    timeout: float = 15.0
    rate_limit: float = 0.5          # minimum seconds between requests
    max_redirects: int = 5
    verify_tls: bool = True
    _last_request: float = field(default=0.0, repr=False)

    def _throttle(self) -> None:
        wait = self.rate_limit - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        # The default context's CA set can be incomplete on Windows; always
        # augment it (best-effort, additive) with the OS / certifi trust store.
        try:
            _load_system_certs(ctx)
        except Exception:
            pass
        return ctx

    def request(self, url: str, method: str = "GET", headers: Optional[dict] = None,
                data: Optional[bytes] = None) -> Response:
        self._throttle()
        hdrs = {"User-Agent": self.user_agent, "Accept": "*/*",
                "Accept-Encoding": "gzip, deflate"}
        if headers:
            hdrs.update(headers)

        # Manual redirect handling so we can cap and observe hops.
        current = url
        start = time.monotonic()
        ctx = self._ctx()
        for _ in range(self.max_redirects + 1):
            req = urllib.request.Request(current, method=method, headers=hdrs, data=data)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                    raw = resp.read()
                    body = _decode_body(raw, resp.headers.get("Content-Encoding", ""))
                    return Response(current, resp.status, dict(resp.headers),
                                    body, time.monotonic() - start)
            except urllib.error.HTTPError as e:
                raw = e.read() if hasattr(e, "read") else b""
                enc = e.headers.get("Content-Encoding", "") if e.headers else ""
                body = _decode_body(raw, enc)
                loc = e.headers.get("Location") if e.headers else None
                if e.code in (301, 302, 303, 307, 308) and loc:
                    current = urljoin(current, loc)
                    method = "GET" if e.code in (301, 302, 303) else method
                    data = None
                    continue
                return Response(current, e.code, dict(e.headers or {}), body,
                                time.monotonic() - start)
            except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError) as e:
                return Response(current, 0, {}, b"", time.monotonic() - start, error=str(e))
        return Response(current, 0, {}, b"", time.monotonic() - start,
                        error="too many redirects")

    def get(self, url: str, **kw) -> Response:
        return self.request(url, "GET", **kw)

    def head(self, url: str, **kw) -> Response:
        return self.request(url, "HEAD", **kw)


def _load_system_certs(ctx: ssl.SSLContext) -> None:
    """Best-effort: load OS trust roots when the default store is empty."""
    # Prefer certifi if it happens to be installed.
    try:
        import certifi  # type: ignore
        ctx.load_verify_locations(certifi.where())
        return
    except Exception:
        pass
    if sys.platform == "win32":
        pem_chunks = []
        for store in ("ROOT", "CA"):
            try:
                for cert, enc, _trust in ssl.enum_certificates(store):
                    if enc == "x509_asn":
                        try:
                            pem_chunks.append(ssl.DER_cert_to_PEM_cert(cert))
                        except Exception:
                            pass
            except Exception:
                pass
        if pem_chunks:
            ctx.load_verify_locations(cadata="".join(pem_chunks))


def _decode_body(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
    except (OSError, zlib.error):
        return raw
    return raw
