"""Attack-surface prioritization.

Turns a flat list of findings into a scored, bucketed queue. The score is a
transparent product of severity, confidence, and a small per-category exposure
factor - not a real CVSS vector, but honest and repeatable. Buckets follow the
P0..P4 scheme: P0 is drop-everything, P4 is informational.
"""
from __future__ import annotations

from typing import List, Tuple

from .report import Finding

# 0..10 base weight per severity.
_SEV_BASE = {
    "Critical": 10.0, "High": 7.5, "Medium": 5.0, "Low": 3.0, "Informational": 1.5,
}
# How much to trust the evidence.
_CONF_W = {
    "Confirmed": 1.0, "Strong indication": 0.85, "Possible": 0.6, "Informational": 0.4,
}
# Exposure nudge per category (default 1.0). Kept modest.
_CAT_F = {
    "exposure": 1.15, "open-redirect": 1.1, "cors": 1.1, "http-methods": 1.05,
    "security-headers": 0.95, "mixed-content": 0.95, "info-disclosure": 0.85,
    "connectivity": 0.5,
}

_PRIORITIES = ["P0", "P1", "P2", "P3", "P4"]


def score_finding(f: Finding) -> Tuple[float, str]:
    base = _SEV_BASE.get(f.severity, 1.5)
    conf = _CONF_W.get(f.confidence, 0.6)
    cat = _CAT_F.get(f.category, 1.0)
    score = round(min(10.0, base * conf * cat), 1)
    if score >= 8:
        prio = "P0"
    elif score >= 6:
        prio = "P1"
    elif score >= 4:
        prio = "P2"
    elif score >= 2:
        prio = "P3"
    else:
        prio = "P4"
    return score, prio


def prioritize(findings: List[Finding]) -> List[Finding]:
    """Set .score and .priority on each finding and return them, worst first."""
    for f in findings:
        f.score, f.priority = score_finding(f)
    return sorted(findings, key=lambda f: (-f.score, f.id))


def priority_summary(findings: List[Finding]) -> dict:
    out = {p: 0 for p in _PRIORITIES}
    for f in findings:
        prio = f.priority or score_finding(f)[1]
        out[prio] += 1
    return out


def format_queue(findings: List[Finding]) -> str:
    """A compact, operator-facing prioritized queue."""
    ranked = prioritize(list(findings))
    lines = ["Prioritized attack surface", ""]
    counts = priority_summary(ranked)
    lines.append("  " + "  ".join(f"{p}:{counts[p]}" for p in _PRIORITIES if counts[p]))
    lines.append("")
    current = None
    for f in ranked:
        if f.priority != current:
            current = f.priority
            lines.append(f"[{current}]")
        lines.append(f"  {f.score:>4}  {f.id}  {f.title}")
        if f.endpoint:
            lines.append(f"        {f.endpoint}"
                         + (f"  (param: {f.parameter})" if f.parameter else ""))
    return "\n".join(lines)
