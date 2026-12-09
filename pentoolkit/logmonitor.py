"""Heuristic indicators for newly appended IIS, Apache, and Nginx log lines.

This module only reads caller-supplied local log text. It never stores the raw
line or source IP, and its matches are indicators for review, not proof of attack.
"""
from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import Iterable
from urllib.parse import unquote


_REQUEST = re.compile(r'"(?P<method>[A-Z]{3,10})\s+(?P<target>\S+)(?:\s+HTTP/[0-9.]+)?"', re.I)
_STATUS = re.compile(r'"\s+(?P<status>[1-5][0-9]{2})\s')
_BRACKET_TIME = re.compile(r'\[(?P<time>[^\]]+)\]')

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Path traversal", re.compile(r"(?:\.\./|\.\.\\|%2e%2e|%252e%252e)")),
    ("SQL injection pattern", re.compile(
        r"(?:union\s+(?:all\s+)?select|information_schema|\bselect\b.{0,40}\bfrom\b|"
        r"\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|sleep\s*\(|benchmark\s*\()")),
    ("Script injection pattern", re.compile(
        r"(?:<\s*script\b|%3c\s*script|javascript\s*:|onerror\s*=|onload\s*=)")),
    ("Command injection pattern", re.compile(
        r"(?:;\s*(?:cat|curl|wget|whoami|id)\b|\|\s*(?:cat|curl|wget|whoami|id)\b|"
        r"`\s*(?:id|whoami|cat)\b|\$\(\s*(?:id|whoami|cat)\b|cmd\.exe|powershell\s+-)")),
    ("Sensitive-file probe", re.compile(
        r"(?:/\.env(?:\b|/)|/\.git(?:\b|/)|/wp-config\.php|/actuator/(?:env|heapdump)|"
        r"/phpmyadmin(?:/|\b)|/vendor/phpunit)")),
    ("Scanner or probe signature", re.compile(
        r"(?:\bsqlmap\b|\bnikto\b|\bnuclei\b|\bzgrab\b|\bmasscan\b)")),
)


def classify_firewall_line(line: str, fields: Iterable[str] | None,
                          include_allowed: bool = False) -> dict | None:
    """Summarize one Windows Defender Firewall W3C log row.

    The raw row is not returned. By default only DROP events create alerts;
    callers can opt in to ALLOW rows to observe successful connections too.
    """
    raw = line.strip()
    if not raw or raw.startswith("#") or not fields:
        return None
    names = [name.lower() for name in fields]
    values = raw.split()
    if len(values) < len(names):
        return None
    entry = dict(zip(names, values))
    action = _safe_log_field(entry.get("action", ""), 16).upper()
    if action != "DROP" and not (include_allowed and action == "ALLOW"):
        return None

    source_ip = _safe_log_field(entry.get("src-ip", ""), 64)
    destination_ip = _safe_log_field(entry.get("dst-ip", ""), 64)
    if not source_ip or not destination_ip or source_ip == "-" or destination_ip == "-":
        return None
    protocol = _safe_log_field(entry.get("protocol", ""), 16).upper()
    protocol = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(protocol, protocol or "?")
    source_port = _safe_log_field(entry.get("src-port", ""), 8)
    destination_port = _safe_log_field(entry.get("dst-port", ""), 8)
    date = _safe_log_field(entry.get("date", ""), 16)
    clock = _safe_log_field(entry.get("time", ""), 16)
    indicator = "Windows Firewall dropped traffic" if action == "DROP" else "Windows Firewall allowed connection"
    path = f"{source_ip}:{source_port} -> {destination_ip}:{destination_port}"
    return {
        "source_type": "Windows Firewall",
        "time": f"{date} {clock}".strip() or datetime.now().strftime("%H:%M:%S"),
        "indicator": indicator,
        "method": protocol,
        "path": path[:180],
        "status": action,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "confidence": "Recorded firewall event; review context",
    }


def _safe_log_field(value: str, limit: int) -> str:
    return "".join(
        character for character in str(value)
        if unicodedata.category(character) not in {"Cc", "Cf", "Zl", "Zp"}
    ).strip()[:limit]


def classify_log_line(line: str, fields: Iterable[str] | None = None) -> dict | None:
    """Return a redacted, compact alert when a new log line matches a heuristic."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    decoded = raw.lower()
    for _ in range(2):
        decoded = unquote(decoded)
    matched = next((name for name, pattern in _RULES if pattern.search(decoded)), None)
    if not matched:
        return None

    method, path, status, timestamp = _extract_request(raw, fields)
    return {
        "time": timestamp or datetime.now().strftime("%H:%M:%S"),
        "indicator": matched,
        "method": method or "—",
        "path": path or "(request path unavailable)",
        "status": status or "—",
        "confidence": "Heuristic indicator · review context",
    }


def _extract_request(line: str, fields: Iterable[str] | None) -> tuple[str, str, str, str]:
    method = path = status = timestamp = ""
    if fields:
        names = list(fields)
        values = line.split()
        if len(values) >= len(names):
            entry = dict(zip(names, values))
            method = entry.get("cs-method", "")
            path = entry.get("cs-uri-stem", "")
            status = entry.get("sc-status", "")
            date = entry.get("date", "")
            clock = entry.get("time", "")
            timestamp = (date + " " + clock).strip()

    if not method:
        request = _REQUEST.search(line)
        if request:
            method = request.group("method").upper()
            path = request.group("target")
            status_match = _STATUS.search(line)
            if status_match:
                status = status_match.group("status")

    if not timestamp:
        bracketed = _BRACKET_TIME.search(line)
        if bracketed:
            timestamp = bracketed.group("time")

    # Remove query data and cap path length so alerts do not retain payload values.
    if path:
        path = path.split("?", 1)[0][:180]
    return method[:10], path, status[:3], timestamp[:32]
