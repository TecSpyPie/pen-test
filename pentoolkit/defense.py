"""Offline heuristics for periodic connections and suspicious DNS in CSV logs.

The analyzer reads only a user-selected CSV file. It performs no network
requests, does not alter the input, and reports indicators for analyst review.
"""
from __future__ import annotations

import csv
import math
import unicodedata
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import median


MAX_ROWS = 100_000
ALIASES = {
    "timestamp": ("timestamp", "time", "ts", "datetime", "event_time", "date_time", "eventtime"),
    "source_ip": ("source_ip", "src_ip", "srcip", "src", "source", "client_ip", "initiator_ip", "device_ip"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "dstip", "dst", "destination", "remote_ip", "server_ip"),
    "destination_port": ("destination_port", "destinationport", "dest_port", "dst_port", "dstport", "dport", "remote_port"),
    "protocol": ("protocol", "proto", "transport"),
    "dns_query": ("dns_query", "query", "dns", "query_name", "domain", "fqdn", "qname", "hostname"),
}


def analyze_csv(path: str | Path, max_rows: int = MAX_ROWS) -> dict:
    """Analyze a network/DNS event CSV and return redacted heuristic indicators."""
    if not 1 <= max_rows <= MAX_ROWS:
        raise ValueError(f"max_rows must be between 1 and {MAX_ROWS:,}.")
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"CSV file not found: {file_path}")

    connection_times: dict[tuple[str, str, int, str], list[datetime]] = defaultdict(list)
    dns_events: dict[tuple[str, str, str], list[datetime]] = defaultdict(list)
    rows_read = 0
    rows_skipped = 0

    with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV is missing a header row.")
        columns = _column_map(reader.fieldnames)
        if "timestamp" not in columns or "source_ip" not in columns:
            raise ValueError("CSV needs timestamp/time and source_ip/src_ip columns.")

        for row in reader:
            rows_read += 1
            if rows_read > max_rows:
                raise ValueError(f"CSV exceeds the {max_rows:,}-row limit; analyze a smaller time window.")
            try:
                timestamp = _parse_timestamp(_value(row, columns, "timestamp"))
            except ValueError:
                rows_skipped += 1
                continue
            source = _safe_value(_value(row, columns, "source_ip"))
            if not source:
                rows_skipped += 1
                continue

            destination = _safe_value(_value(row, columns, "destination_ip"))
            port_text = _value(row, columns, "destination_port")
            if destination and port_text:
                try:
                    port = int(port_text)
                except (TypeError, ValueError):
                    port = 0
                if 1 <= port <= 65535:
                    protocol = (_value(row, columns, "protocol") or "unknown").lower()[:16]
                    connection_times[(source, destination, port, protocol)].append(timestamp)

            query = _normalize_dns(_value(row, columns, "dns_query"))
            if query:
                reason = _dns_reason(query)
                if reason:
                    dns_events[(source, query, reason)].append(timestamp)

    indicators = _periodic_indicators(connection_times)
    indicators.extend(_dns_indicators(dns_events))
    indicators.sort(key=lambda item: (item["type"], item.get("source_ip", ""),
                                      item.get("destination_ip", item.get("query", ""))))
    return {
        "source_file": file_path.name,
        "rows_read": rows_read,
        "rows_skipped": rows_skipped,
        "indicator_count": len(indicators),
        "indicators": indicators,
        "notice": "Heuristic indicators only; investigate context before drawing conclusions.",
    }


def _column_map(fieldnames: list[str]) -> dict[str, str]:
    normalized = {str(name).strip().lower().replace("-", "_").replace(" ", "_"): name
                  for name in fieldnames if name is not None}
    result = {}
    for canonical, names in ALIASES.items():
        for candidate in names:
            if candidate in normalized:
                result[canonical] = normalized[candidate]
                break
    return result


def _value(row: dict, columns: dict[str, str], key: str) -> str:
    column = columns.get(key)
    value = row.get(column, "") if column else ""
    return str(value or "").strip()


def _parse_timestamp(value: str) -> datetime:
    raw = value.strip()
    if not raw:
        raise ValueError("missing timestamp")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        parsed = None
        for pattern in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S",
                        "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                parsed = datetime.strptime(raw, pattern)
                break
            except ValueError:
                continue
        if parsed is None:
            raise ValueError("unsupported timestamp")
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _safe_value(value: str, limit: int = 128) -> str:
    # Log files are untrusted input. Strip terminal controls and Unicode line
    # separators before any values can reach a terminal or the GUI output pane.
    cleaned = "".join(
        char for char in str(value)
        if unicodedata.category(char) not in {"Cc", "Cf", "Zl", "Zp"}
    )
    return cleaned.strip()[:limit]


def _periodic_indicators(groups: dict) -> list[dict]:
    found = []
    for (source, destination, port, protocol), timestamps in groups.items():
        if len(timestamps) < 6:
            continue
        ordered = sorted(timestamps)
        intervals = [(right - left).total_seconds()
                     for left, right in zip(ordered, ordered[1:])]
        intervals = [value for value in intervals if value > 0]
        if len(intervals) < 5:
            continue
        typical = median(intervals)
        if not 10 <= typical <= 3600:
            continue
        jitter = median([abs(value - typical) for value in intervals]) / typical
        if jitter > 0.15:
            continue
        found.append({
            "type": "Possible periodic beaconing",
            "confidence": "Heuristic",
            "source_ip": source,
            "destination_ip": destination,
            "destination_port": port,
            "protocol": protocol,
            "events": len(ordered),
            "typical_interval_seconds": round(typical, 2),
            "relative_jitter": round(jitter, 3),
            "first_seen_utc": ordered[0].isoformat(),
            "last_seen_utc": ordered[-1].isoformat(),
        })
    return found


def _normalize_dns(value: str) -> str:
    query = _safe_value(value, 512).lower().rstrip(".")
    if not query or query in {"-", "localhost"}:
        return ""
    if query.endswith((".in-addr.arpa", ".ip6.arpa")):
        return ""
    try:
        return query.encode("idna").decode("ascii")
    except UnicodeError:
        return query[:255]


def _dns_reason(query: str) -> str:
    labels = query.split(".")
    if len(query) > 180:
        return "Unusually long DNS name"
    if len(labels) >= 6 and len(query) >= 80:
        return "Deep, unusually long DNS name"
    suspicious = [label for label in labels[:-2]
                  if len(label) >= 16 and _entropy(label) >= 3.5]
    if any(len(label) >= 28 for label in labels[:-1]):
        return "Very long DNS label"
    if suspicious:
        return "High-entropy DNS label"
    return ""


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _dns_indicators(groups: dict) -> list[dict]:
    found = []
    for (source, query, reason), timestamps in groups.items():
        ordered = sorted(timestamps)
        found.append({
            "type": reason,
            "confidence": "Heuristic",
            "source_ip": source,
            "query": query,
            "events": len(ordered),
            "first_seen_utc": ordered[0].isoformat(),
            "last_seen_utc": ordered[-1].isoformat(),
        })
    return found
