"""Parameter mining and classification.

Takes the forms and query strings the crawler already collected and groups each
parameter by likely behaviour, so the tester knows which knobs are worth poking
(and which validation they imply). Values are never retained - only names,
locations, and a redacted marker.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, parse_qsl
from typing import Dict, List

# name-pattern -> classification. First match wins; order matters.
_RULES = [
    ("auth-session",      re.compile(r"(?i)(csrf|xsrf|token|session|sid|jwt|api[_-]?key|access[_-]?token|auth[_-]?token|bearer|password|passwd|pwd|secret)")),
    ("url-redirect",      re.compile(r"^(redirect|redirect_uri|redirect_url|url|next|return|returnurl|return_url|dest|destination|continue|goto|target|redir|forward|rurl)$", re.I)),
    ("callback-webhook",  re.compile(r"^(callback|webhook|jsonp|cb|notify_url|hook)$", re.I)),
    ("file-path",         re.compile(r"^(file|filename|filepath|path|dir|folder|doc|document|template|include|load|download|attachment|img|image|src)$", re.I)),
    ("template-expr",     re.compile(r"^(template|tpl|expr|expression|eval|code|format|render)$", re.I)),
    ("identifier",        re.compile(r"(^id$|_id$|^uid$|^uuid$|^guid$|^oid$|^pid$|^account|^user(name)?$|^email$|^order|^invoice|^ref$|number$|^no$)", re.I)),
    ("search-filter",     re.compile(r"^(q|query|search|s|keyword|kw|filter|find|term)$", re.I)),
    ("sort-order",        re.compile(r"^(sort|order|orderby|order_by|dir|direction|asc|desc)$", re.I)),
    ("pagination",        re.compile(r"^(page|p|offset|limit|start|count|per_page|perpage|size|rows|skip|cursor)$", re.I)),
    ("user-html",         re.compile(r"^(html|content|body|message|msg|comment|desc|description|bio|about|note|text)$", re.I)),
]


@dataclass
class Param:
    name: str
    location: str              # query | body
    classification: str
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "location": self.location,
                "classification": self.classification,
                "example": "[REDACTED]", "sources": sorted(set(self.sources))[:5]}


def classify(name: str) -> str:
    for label, rx in _RULES:
        if rx.search(name):
            return label
    return "unknown"


def mine(crawl_result) -> Dict[str, dict]:
    """Mine params from a CrawlResult's links (query) and forms (body/query)."""
    params: Dict[tuple, Param] = {}

    def record(name: str, location: str, source: str) -> None:
        if not name:
            return
        key = (name.lower(), location)
        p = params.get(key)
        if p is None:
            p = Param(name=name, location=location, classification=classify(name))
            params[key] = p
        p.sources.append(source)

    for url in list(crawl_result.links) + [crawl_result.start]:
        for name, _value in parse_qsl(urlsplit(url).query):
            record(name, "query", url.split("?")[0])

    for form in crawl_result.forms:
        loc = "query" if form.method == "GET" else "body"
        for name in form.inputs:
            record(name, loc, f"{form.method} {form.action}")

    # group for a tidy report
    grouped: Dict[str, List[dict]] = {}
    for p in params.values():
        grouped.setdefault(p.classification, []).append(p.to_dict())
    for lst in grouped.values():
        lst.sort(key=lambda d: d["name"])
    return {
        "total": len(params),
        "by_classification": dict(sorted(grouped.items(),
                                         key=lambda kv: (-len(kv[1]), kv[0]))),
    }
