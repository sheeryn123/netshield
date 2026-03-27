"""Tests for the alert aggregation module."""

import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from app.alerting.aggregator import AlertAggregator, AlertDeduplicator


class TestAlertAggregator:
    def setup_method(self):
        self.aggregator = AlertAggregator(
            aggregation_window=timedelta(minutes=5),
            cooldown_period=timedelta(minutes=10),
        )

    def test_build_key_deterministic(self):
        key1 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2")
        key2 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2")
        assert key1 == key2

    def test_build_key_different_threats(self):
        key1 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2")
        key2 = self.aggregator.build_key("probe", "10.0.0.1", "10.0.0.2")
        assert key1 != key2

    def test_build_key_different_sources(self):
        key1 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2")
        key2 = self.aggregator.build_key("dos", "10.0.0.3", "10.0.0.2")
        assert key1 != key2

    def test_build_key_with_port(self):
        key1 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2", 80)
        key2 = self.aggregator.build_key("dos", "10.0.0.1", "10.0.0.2", 443)
        assert key1 != key2

    def test_should_aggregate_open_within_window(self):
        now = datetime.now(timezone.utc)
        alert = MagicMock()
        alert.status = "open"
        alert.last_seen = now - timedelta(minutes=2)
        alert.occurrence_count = 5

        assert self.aggregator.should_aggregate(alert, now) is True

    def test_should_not_aggregate_resolved(self):
        now = datetime.now(timezone.utc)
        alert = MagicMock()
        alert.status = "resolved"
        alert.last_seen = now - timedelta(minutes=1)
        alert.occurrence_count = 1

        assert self.aggregator.should_aggregate(alert, now) is False

    def test_should_not_aggregate_outside_window(self):
        now = datetime.now(timezone.utc)
        alert = MagicMock()
        alert.status = "open"
        alert.last_seen = now - timedelta(minutes=10)  # Beyond 5-minute window
        alert.occurrence_count = 1

        assert self.aggregator.should_aggregate(alert, now) is False

    def test_should_not_aggregate_max_count(self):
        now = datetime.now(timezone.utc)
        alert = MagicMock()
        alert.status = "open"
        alert.last_seen = now - timedelta(minutes=1)
        alert.occurrence_count = 1000  # At max

        assert self.aggregator.should_aggregate(alert, now) is False

    def test_should_aggregate_none_returns_false(self):
        assert self.aggregator.should_aggregate(None, datetime.now(timezone.utc)) is False

    def test_cooldown_check(self):
        now = datetime.now(timezone.utc)
        key = "test_key"

        assert self.aggregator.is_in_cooldown(key, now) is False

        self.aggregator.record_alert(key, now)
        assert self.aggregator.is_in_cooldown(key, now + timedelta(minutes=5)) is True
        assert self.aggregator.is_in_cooldown(key, now + timedelta(minutes=15)) is False

    def test_aggregation_stats(self):
        alerts = [
            {
                "severity": "high", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                "occurrence_count": 5,
                "first_seen": datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
                "last_seen": datetime(2026, 1, 1, 10, 30, tzinfo=timezone.utc),
            },
            {
                "severity": "critical", "src_ip": "10.0.0.3", "dst_ip": "10.0.0.2",
                "occurrence_count": 3,
                "first_seen": datetime(2026, 1, 1, 10, 10, tzinfo=timezone.utc),
                "last_seen": datetime(2026, 1, 1, 10, 45, tzinfo=timezone.utc),
            },
        ]
        stats = self.aggregator.compute_aggregation_stats(alerts)
        assert stats["alert_count"] == 2
        assert stats["total_occurrences"] == 8
        assert stats["unique_sources"] == 2
        assert stats["highest_severity"] == "critical"

    def test_empty_stats(self):
        stats = self.aggregator.compute_aggregation_stats([])
        assert stats["count"] == 0


class TestAlertDeduplicator:
    def setup_method(self):
        self.dedup = AlertDeduplicator(cache_size=100, ttl_seconds=60)

    def test_first_occurrence_not_duplicate(self):
        now = datetime.now(timezone.utc)
        fp = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2", 12345, 80)
        assert self.dedup.is_duplicate(fp, now) is False

    def test_repeated_occurrence_is_duplicate(self):
        now = datetime.now(timezone.utc)
        fp = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2", 12345, 80)

        self.dedup.record(fp, now)
        assert self.dedup.is_duplicate(fp, now + timedelta(seconds=30)) is True

    def test_after_ttl_not_duplicate(self):
        now = datetime.now(timezone.utc)
        fp = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2", 12345, 80)

        self.dedup.record(fp, now)
        assert self.dedup.is_duplicate(fp, now + timedelta(seconds=120)) is False

    def test_different_fingerprints(self):
        fp1 = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2", 12345, 80)
        fp2 = self.dedup.fingerprint("probe", "10.0.0.1", "10.0.0.2", 12345, 80)
        assert fp1 != fp2

    def test_fingerprint_deterministic(self):
        fp1 = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2")
        fp2 = self.dedup.fingerprint("dos", "10.0.0.1", "10.0.0.2")
        assert fp1 == fp2
