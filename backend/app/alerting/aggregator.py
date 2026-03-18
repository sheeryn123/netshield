"""
Alert aggregation and deduplication.

Groups similar alerts to reduce noise and provide better context.
Uses time-window and attribute-based aggregation.
"""

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

DEFAULT_AGGREGATION_WINDOW = timedelta(minutes=5)
DEFAULT_COOLDOWN = timedelta(minutes=10)


class AlertAggregator:
    """
    Aggregate similar alerts within configurable time windows.

    Alerts are grouped by a composite key derived from threat type,
    source IP, and destination IP. Within an aggregation window,
    duplicate alerts increment the occurrence counter instead of
    creating new entries.
    """

    def __init__(
        self,
        aggregation_window: Optional[timedelta] = None,
        cooldown_period: Optional[timedelta] = None,
        max_aggregation_count: int = 1000,
    ):
        self.aggregation_window = aggregation_window or DEFAULT_AGGREGATION_WINDOW
        self.cooldown_period = cooldown_period or DEFAULT_COOLDOWN
        self.max_aggregation_count = max_aggregation_count
        self._last_alert_times: Dict[str, datetime] = {}

    def build_key(
        self,
        threat_type: str,
        src_ip: str,
        dst_ip: str = "",
        dst_port: Optional[int] = None,
    ) -> str:
        """
        Build a deterministic aggregation key from alert attributes.

        Alerts with the same key within the aggregation window are
        considered duplicates.
        """
        components = [
            threat_type.lower(),
            src_ip,
            dst_ip,
        ]
        if dst_port is not None:
            components.append(str(dst_port))

        raw = "|".join(components)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def should_aggregate(self, existing_alert: Any, current_time: datetime) -> bool:
        """
        Determine if a new occurrence should be aggregated into an
        existing alert rather than creating a new one.

        Criteria:
        - The existing alert is still open or investigating
        - The existing alert's last_seen is within the aggregation window
        - The occurrence count hasn't exceeded the maximum
        """
        if existing_alert is None:
            return False

        # Check status
        status = getattr(existing_alert, "status", "open")
        if status not in ("open", "investigating"):
            return False

        # Check time window
        last_seen = getattr(existing_alert, "last_seen", None)
        if last_seen is not None:
            if isinstance(last_seen, datetime):
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
                if current_time.tzinfo is None:
                    current_time = current_time.replace(tzinfo=timezone.utc)
                time_diff = current_time - last_seen
                if time_diff > self.aggregation_window:
                    return False

        # Check max aggregation count
        count = getattr(existing_alert, "occurrence_count", 1)
        if count >= self.max_aggregation_count:
            return False

        return True

    def is_in_cooldown(self, aggregation_key: str, current_time: datetime) -> bool:
        """
        Check if an aggregation key is in its cooldown period.

        During cooldown, new alerts with this key are suppressed.
        """
        last_time = self._last_alert_times.get(aggregation_key)
        if last_time is None:
            return False

        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=timezone.utc)
        if last_time.tzinfo is None:
            last_time = last_time.replace(tzinfo=timezone.utc)

        return (current_time - last_time) < self.cooldown_period

    def record_alert(self, aggregation_key: str, timestamp: datetime) -> None:
        """Record that an alert was generated for a key."""
        self._last_alert_times[aggregation_key] = timestamp

        # Clean old entries
        cutoff = timestamp - self.cooldown_period * 2
        stale_keys = [
            k for k, v in self._last_alert_times.items()
            if v < cutoff
        ]
        for k in stale_keys:
            del self._last_alert_times[k]

    def compute_aggregation_stats(
        self, alerts: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Compute statistics across a group of aggregated alerts.
        """
        if not alerts:
            return {"count": 0}

        total_occurrences = sum(a.get("occurrence_count", 1) for a in alerts)
        unique_sources = len(set(a.get("src_ip", "") for a in alerts if a.get("src_ip")))
        unique_targets = len(set(a.get("dst_ip", "") for a in alerts if a.get("dst_ip")))

        severities = [a.get("severity", "info") for a in alerts]
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        max_severity = max(severities, key=lambda s: severity_order.get(s, 0))

        timestamps = []
        for a in alerts:
            first = a.get("first_seen")
            last = a.get("last_seen")
            if first:
                timestamps.append(first)
            if last:
                timestamps.append(last)

        return {
            "alert_count": len(alerts),
            "total_occurrences": total_occurrences,
            "unique_sources": unique_sources,
            "unique_targets": unique_targets,
            "highest_severity": max_severity,
            "time_span": (
                (max(timestamps) - min(timestamps)).total_seconds()
                if timestamps else 0
            ),
        }


class AlertDeduplicator:
    """
    Exact-match deduplication for rapidly firing alerts.

    Uses a fixed-size cache of recent alert fingerprints to prevent
    identical alerts from being created.
    """

    def __init__(self, cache_size: int = 10000, ttl_seconds: int = 300):
        self.cache_size = cache_size
        self.ttl_seconds = ttl_seconds
        self._cache: Dict[str, datetime] = {}

    def is_duplicate(self, fingerprint: str, current_time: datetime) -> bool:
        """Check if this exact alert was recently seen."""
        if fingerprint in self._cache:
            last_seen = self._cache[fingerprint]
            if (current_time - last_seen).total_seconds() < self.ttl_seconds:
                return True
        return False

    def record(self, fingerprint: str, timestamp: datetime) -> None:
        """Record an alert fingerprint."""
        self._cache[fingerprint] = timestamp

        # Evict old entries if cache is too large
        if len(self._cache) > self.cache_size:
            cutoff = timestamp - timedelta(seconds=self.ttl_seconds)
            self._cache = {
                k: v for k, v in self._cache.items()
                if v >= cutoff
            }

    def fingerprint(
        self,
        threat_type: str,
        src_ip: str,
        dst_ip: str,
        src_port: int = 0,
        dst_port: int = 0,
    ) -> str:
        """Generate an exact-match fingerprint for deduplication."""
        raw = f"{threat_type}|{src_ip}|{dst_ip}|{src_port}|{dst_port}"
        return hashlib.md5(raw.encode()).hexdigest()
