"""Findings model and report rendering (Markdown / HTML / JSON).

A Finding is the common currency of the toolkit: the scanner emits them,
you can add them by hand, and the report renderer turns a collection into a
shareable document.
"""
from __future__ import annotations

import json
import html
import datetime
from dataclasses import dataclass, field, asdict
from typing import List

SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCES = ["Informational", "Possible", "Strong indication", "Confirmed"]


@dataclass
class Finding:
    id: str
    title: str
    severity: str = "Informational"
    confidence: str = "Possible"
    asset: str = ""
    endpoint: str = ""
    parameter: str = ""
    category: str = ""
    summary: str = ""
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    status: str = "Open"
    priority: str = ""
    score: float = 0.0
    source: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"confidence must be one of {CONFIDENCES}")

    @property
    def rank(self) -> int:
        return _SEV_ORDER[self.severity]


@dataclass
class Report:
    target: str
    findings: List[Finding] = field(default_factory=list)
    created: str = field(default_factory=lambda: datetime.datetime.now().isoformat(timespec="seconds"))

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: f.rank, reverse=True)

    def counts(self) -> dict:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] += 1
        return out

    # ---- renderers -------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps({
            "target": self.target, "created": self.created,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.sorted_findings()],
        }, indent=2)

    def to_markdown(self) -> str:
        lines = [f"# Security Assessment Report: {self.target}", "",
                 f"*Generated: {self.created}*", "", "## Summary", ""]
        counts = self.counts()
        lines.append("| Severity | Count |")
        lines.append("|---|---|")
        for sev in reversed(SEVERITIES):
            lines.append(f"| {sev} | {counts[sev]} |")
        lines += ["", "## Findings", ""]
        if not self.findings:
            lines.append("_No findings recorded._")
        for f in self.sorted_findings():
            lines += [
                f"### {f.id}: {f.title}", "",
                f"- **Severity:** {f.severity}",
                f"- **Priority:** {f.priority or '-'}",
                f"- **Confidence:** {f.confidence}",
                f"- **Status:** {f.status}",
                f"- **Source:** {f.source or '-'}",
                f"- **Asset:** {f.asset or '-'}",
                f"- **Endpoint:** {f.endpoint or '-'}",
                f"- **Parameter:** {f.parameter or '-'}",
                f"- **Category:** {f.category or '-'}", "",
                "**Summary**", "", f.summary or "_n/a_", "",
                "**Evidence**", "", "```", f.evidence or "n/a", "```", "",
                "**Impact**", "", f.impact or "_n/a_", "",
                "**Remediation**", "", f.remediation or "_n/a_", "",
                "---", "",
            ]
        return "\n".join(lines)

    def to_html(self) -> str:
        counts = self.counts()
        colors = {"Critical": "#b00020", "High": "#d9480f", "Medium": "#e8a400",
                  "Low": "#3b7a57", "Informational": "#5a6673"}
        rows = "".join(
            f"<tr><td><span class='pill' style='background:{colors[s]}'>{s}</span></td>"
            f"<td>{counts[s]}</td></tr>" for s in reversed(SEVERITIES))
        prioritized = any(f.priority for f in self.findings)
        ordered = (sorted(self.findings, key=lambda f: -f.score)
                   if prioritized else self.sorted_findings())
        pcolors = {"P0": "#b00020", "P1": "#d9480f", "P2": "#e8a400",
                   "P3": "#3b7a57", "P4": "#5a6673"}
        queue_html = ""
        if prioritized:
            qr = []
            for f in ordered:
                col = pcolors.get(f.priority, "#5a6673")
                qr.append(
                    "<tr><td><span class='pill' style='background:" + col + "'>"
                    + html.escape(f.priority or "-") + "</span></td><td>"
                    + ("%g" % f.score) + "</td><td>" + html.escape(f.id)
                    + "</td><td>" + html.escape(f.title) + "</td><td>"
                    + html.escape(f.endpoint or "-") + "</td></tr>")
            queue_html = ("<h2>Prioritized queue</h2><table><tr><th>Priority</th>"
                          "<th>Score</th><th>ID</th><th>Title</th><th>Endpoint</th></tr>"
                          + "".join(qr) + "</table>")
        cards = []
        for f in ordered:
            cards.append(f"""
            <div class="card">
              <div class="chead">
                <span class="pill" style="background:{colors[f.severity]}">{html.escape(f.severity)}</span>
                <h3>{html.escape(f.id)}: {html.escape(f.title)}</h3>
              </div>
              <p class="meta">Priority: {html.escape(f.priority or '-')} &middot; Confidence: {html.escape(f.confidence)} &middot;
                 Source: {html.escape(f.source or '-')} &middot;
                 Asset: {html.escape(f.asset or '-')} &middot;
                 Endpoint: {html.escape(f.endpoint or '-')} &middot;
                 Category: {html.escape(f.category or '-')}</p>
              <p><strong>Summary.</strong> {html.escape(f.summary or 'n/a')}</p>
              <pre>{html.escape(f.evidence or 'n/a')}</pre>
              <p><strong>Impact.</strong> {html.escape(f.impact or 'n/a')}</p>
              <p><strong>Remediation.</strong> {html.escape(f.remediation or 'n/a')}</p>
            </div>""")
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Assessment Report: {html.escape(self.target)}</title>
<style>
  body {{ font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 900px;
         color: #1a1a1a; padding: 0 1rem; }}
  h1 {{ margin-bottom: .25rem; }}
  .sub {{ color: #666; margin-top: 0; }}
  table {{ border-collapse: collapse; margin: 1rem 0; }}
  td, th {{ border: 1px solid #ddd; padding: .4rem .8rem; }}
  .pill {{ color: #fff; border-radius: 10px; padding: .1rem .6rem; font-size: .8rem; }}
  .card {{ border: 1px solid #e3e3e3; border-radius: 10px; padding: 1rem 1.2rem;
          margin: 1rem 0; box-shadow: 0 1px 3px rgba(0,0,0,.05); }}
  .chead {{ display: flex; align-items: center; gap: .6rem; }}
  .chead h3 {{ margin: 0; font-size: 1.05rem; }}
  .meta {{ color: #666; font-size: .85rem; }}
  pre {{ background: #f6f8fa; padding: .7rem; border-radius: 6px; overflow-x: auto; }}
</style></head><body>
<h1>Security Assessment Report</h1>
<p class="sub">Target: <strong>{html.escape(self.target)}</strong> &middot; Generated: {self.created}</p>
<h2>Summary</h2>
<table><tr><th>Severity</th><th>Count</th></tr>{rows}</table>
{queue_html}
<h2>Findings</h2>
{''.join(cards) or '<p><em>No findings recorded.</em></p>'}
</body></html>"""
