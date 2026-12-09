"""Conservative, same-origin web crawler (standard library only).

Bounded by page count and depth, rate-limited through the shared HttpClient,
and robots-aware by default. It collects pages, links, and HTML forms so the
scanner and parameter mining have a real surface to work from. It only issues
GET requests and never submits a form.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib import robotparser
from urllib.parse import urljoin, urlsplit, urlunsplit
from typing import List, Optional, Set, Dict

from .http import HttpClient


@dataclass
class Form:
    action: str
    method: str
    inputs: List[str] = field(default_factory=list)


@dataclass
class Page:
    url: str
    status: int
    content_type: str
    size: int
    depth: int


@dataclass
class CrawlResult:
    start: str
    pages: List[Page] = field(default_factory=list)
    links: Set[str] = field(default_factory=set)
    forms: List[Form] = field(default_factory=list)
    out_of_scope: Set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {
            "start": self.start,
            "pages": [vars(p) for p in self.pages],
            "links": sorted(self.links),
            "forms": [vars(f) for f in self.forms],
            "out_of_scope": sorted(self.out_of_scope),
            "counts": {"pages": len(self.pages), "links": len(self.links),
                       "forms": len(self.forms)},
        }


class _HtmlExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[Form] = []
        self._form: Optional[Form] = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "img", "iframe", "source") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self._form = Form(action=a.get("action", ""),
                              method=(a.get("method", "get") or "get").upper())
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = a.get("name")
            if name:
                self._form.inputs.append(name)

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _norm(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


@dataclass
class Crawler:
    client: HttpClient = field(default_factory=HttpClient)
    max_pages: int = 50
    max_depth: int = 2
    same_origin: bool = True
    respect_robots: bool = True

    def crawl(self, start_url: str) -> CrawlResult:
        if not start_url.startswith(("http://", "https://")):
            start_url = "https://" + start_url
        start = _norm(start_url)
        origin = urlsplit(start).netloc
        result = CrawlResult(start=start)

        rp = None
        if self.respect_robots:
            rp = self._load_robots(start)

        seen: Set[str] = set()
        queue: List[tuple] = [(start, 0)]
        while queue and len(result.pages) < self.max_pages:
            url, depth = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            if rp is not None and not rp.can_fetch(self.client.user_agent, url):
                continue

            resp = self.client.get(url)
            ctype = resp.headers.get("Content-Type", "") if resp.headers else ""
            result.pages.append(Page(url, resp.status, ctype.split(";")[0],
                                     resp.size, depth))
            if resp.error or "html" not in ctype.lower():
                continue

            ex = _HtmlExtractor()
            try:
                ex.feed(resp.text)
            except Exception:
                pass

            for form in ex.forms:
                form.action = urljoin(url, form.action) if form.action else url
                result.forms.append(form)

            for raw in ex.links:
                if raw.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
                    continue
                absu = _norm(urljoin(url, raw))
                in_scope = urlsplit(absu).netloc == origin
                if not in_scope:
                    if self.same_origin:
                        result.out_of_scope.add(absu)
                        continue
                result.links.add(absu)
                if (in_scope and depth < self.max_depth and absu not in seen
                        and len(result.pages) + len(queue) < self.max_pages):
                    queue.append((absu, depth + 1))
        return result

    def _load_robots(self, start: str):
        parts = urlsplit(start)
        robots_url = urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))
        resp = self.client.get(robots_url)
        rp = robotparser.RobotFileParser()
        if resp.error or resp.status != 200:
            rp.parse([])            # nothing disallowed
        else:
            rp.parse(resp.text.splitlines())
        return rp
