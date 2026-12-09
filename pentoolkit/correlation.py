"""Bounded in-memory correlation for Windows Firewall drop events."""
from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timedelta


class FirewallCorrelator:
    """Group repeated drops by source, protocol, and destination port."""

    def __init__(self, window_seconds: int = 60, threshold: int = 5,
                 max_groups: int = 512, max_events_per_group: int = 512,
                 max_recent_drops: int = 10_000):
        if (window_seconds < 1 or threshold < 2 or max_groups < 1 or
                max_events_per_group < threshold or max_recent_drops < 1):
            raise ValueError("correlation limits must be positive and hold at least the threshold")
        self.window_seconds = window_seconds
        self.threshold = threshold
        self.max_groups = max_groups
        self.max_events_per_group = max_events_per_group
        self.max_recent_drops = max_recent_drops
        self._window = timedelta(seconds=window_seconds)
        self._groups: OrderedDict[tuple[str, str, str], dict] = OrderedDict()
        self._recent_drops: deque[datetime] = deque(maxlen=max_recent_drops)

    def observe(self, alert: dict) -> tuple[dict | None, bool]:
        """Return an updated burst summary and whether it crossed threshold now."""
        if alert.get("source_type") != "Windows Firewall" or alert.get("status") != "DROP":
            return None, False

        source = str(alert.get("source_ip", ""))
        protocol = str(alert.get("method", "?")).upper()
        port = str(alert.get("destination_port", "-"))
        destination = str(alert.get("destination_ip", ""))
        if not source:
            return None, False
        timestamp = self._timestamp(alert.get("time", ""))
        self._recent_drops.append(timestamp)
        key = (source, protocol, port)
        state = self._groups.get(key)
        if (state is None or timestamp < state["last_seen"] or
                timestamp - state["last_seen"] > self._window):
            state = {
                "started": timestamp,
                "last_seen": timestamp,
                "events": deque(maxlen=self.max_events_per_group),
                "announced": False,
                "burst_id": "\x1f".join((source, protocol, port, timestamp.isoformat())),
            }
            self._groups[key] = state

        events = state["events"]
        cutoff = timestamp - self._window
        while events and events[0][0] < cutoff:
            events.popleft()
        events.append((timestamp, destination))
        state["last_seen"] = timestamp
        self._groups.move_to_end(key)
        while len(self._groups) > self.max_groups:
            self._groups.popitem(last=False)

        if len(events) < self.threshold:
            return None, False
        newly_detected = not state["announced"]
        state["announced"] = True
        destinations = sorted({address for _, address in events if address})
        summary = {
            "burst_id": state["burst_id"],
            "first_seen": state["started"].strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": source,
            "protocol": protocol,
            "destination_port": port,
            "events": len(events),
            "events_capped": len(events) == self.max_events_per_group,
            "destination_count": len(destinations),
            "destinations": destinations[:5],
            "window_seconds": self.window_seconds,
        }
        return summary, newly_detected

    def recent_activity(self, minutes: int = 30,
                        now: datetime | None = None) -> list[int]:
        """Return bounded per-minute DROP counts, oldest bucket first."""
        if minutes < 1:
            raise ValueError("minutes must be positive")
        current = now or datetime.now()
        current_minute = current.replace(second=0, microsecond=0)
        start = current_minute - timedelta(minutes=minutes - 1)
        self._recent_drops = deque(
            (stamp for stamp in self._recent_drops if stamp >= start),
            maxlen=self.max_recent_drops)
        buckets = [0] * minutes
        for stamp in self._recent_drops:
            offset = int((current - stamp).total_seconds() // 60)
            if 0 <= offset < minutes:
                buckets[minutes - 1 - offset] += 1
        return buckets

    @staticmethod
    def _timestamp(value: str) -> datetime:
        try:
            return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return datetime.now()
