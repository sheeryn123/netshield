"""Tests for the severity classification module."""

import pytest
from app.alerting.severity_classifier import SeverityClassifier, SEVERITY_LEVELS


class TestSeverityClassifier:
    def setup_method(self):
        self.classifier = SeverityClassifier()

    def test_u2r_is_critical(self):
        severity = self.classifier.classify(
            threat_type="u2r",
            confidence=0.9,
            packet_data={"dst_port": 22},
        )
        assert severity == "critical"

    def test_dos_high_confidence(self):
        severity = self.classifier.classify(
            threat_type="dos",
            confidence=0.95,
            packet_data={"dst_port": 80},
        )
        assert severity in ("high", "critical")

    def test_probe_medium_confidence(self):
        severity = self.classifier.classify(
            threat_type="probe",
            confidence=0.6,
            packet_data={"dst_port": 8080},
        )
        assert severity in ("medium", "low")

    def test_low_confidence_reduces_severity(self):
        severity = self.classifier.classify(
            threat_type="probe",
            confidence=0.3,
            packet_data={"dst_port": 8080},
        )
        assert severity in ("low", "info")

    def test_critical_port_escalation(self):
        severity = self.classifier.classify(
            threat_type="probe",
            confidence=0.7,
            packet_data={"dst_port": 3389},  # RDP - critical port
        )
        assert severity in ("medium", "high", "critical")

    def test_normal_is_info(self):
        severity = self.classifier.classify(
            threat_type="normal",
            confidence=0.99,
            packet_data={"dst_port": 80},
        )
        assert severity == "info"

    def test_escalate(self):
        assert self.classifier.escalate("low") == "medium"
        assert self.classifier.escalate("medium") == "high"
        assert self.classifier.escalate("high") == "critical"
        assert self.classifier.escalate("critical") == "critical"  # Already max

    def test_deescalate(self):
        assert self.classifier.deescalate("critical") == "high"
        assert self.classifier.deescalate("high") == "medium"
        assert self.classifier.deescalate("info") == "info"  # Already min

    def test_severity_to_numeric(self):
        assert SeverityClassifier.severity_to_numeric("info") == 0
        assert SeverityClassifier.severity_to_numeric("critical") == 4

    def test_is_actionable(self):
        assert SeverityClassifier.is_actionable("critical") is True
        assert SeverityClassifier.is_actionable("high") is True
        assert SeverityClassifier.is_actionable("medium") is False
        assert SeverityClassifier.is_actionable("low") is False

    def test_response_time_sla(self):
        assert SeverityClassifier.get_response_time_sla("critical") == 5
        assert SeverityClassifier.get_response_time_sla("high") == 15
        assert SeverityClassifier.get_response_time_sla("medium") == 60
        assert SeverityClassifier.get_response_time_sla("low") == 240

    def test_large_payload_escalation(self):
        severity = self.classifier.classify(
            threat_type="r2l",
            confidence=0.8,
            packet_data={"dst_port": 22, "payload_size": 50000},
        )
        assert severity in ("high", "critical")

    def test_repeated_attacks_escalation(self):
        severity = self.classifier.classify(
            threat_type="dos",
            confidence=0.7,
            packet_data={"dst_port": 80},
            occurrence_count=100,
        )
        assert severity in ("high", "critical")
