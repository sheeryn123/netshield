"""Tests for the alerting subsystem: SIEM export, notifier, report generation."""

import pytest
from datetime import datetime, timezone

from app.alerting.siem_exporter import SIEMExporter, CEF_SEVERITY_MAP
from app.alerting.notifier import AlertNotifier
from app.alerting.report_generator import ReportGenerator


class TestSIEMExporter:
    def setup_method(self):
        self.exporter = SIEMExporter(
            host="127.0.0.1",
            port=514,
            protocol="udp",
            enabled=False,  # Don't actually connect in tests
        )

    def test_format_cef(self, sample_alert_data):
        cef = self.exporter.format_cef(sample_alert_data)
        assert cef.startswith("CEF:0|NetShield|IDS|1.0|")
        assert "dos" in cef
        assert "src=192.168.1.100" in cef
        assert "dst=10.0.0.1" in cef

    def test_format_cef_severity_mapping(self):
        for severity, expected_num in CEF_SEVERITY_MAP.items():
            data = {"severity": severity, "title": "Test", "category": "test"}
            cef = self.exporter.format_cef(data)
            assert f"|{expected_num}|" in cef

    def test_format_syslog(self, sample_alert_data):
        syslog = self.exporter.format_syslog(sample_alert_data)
        assert "netshield-ids" in syslog
        assert "netshield" in syslog
        assert sample_alert_data["alert_id"] in syslog

    def test_format_syslog_contains_structured_data(self, sample_alert_data):
        syslog = self.exporter.format_syslog(sample_alert_data)
        assert "srcIP=" in syslog
        assert "dstIP=" in syslog
        assert "threatType=" in syslog

    def test_export_when_disabled(self, sample_alert_data):
        result = self.exporter.export_alert(sample_alert_data)
        assert result is False  # disabled

    def test_is_connected_default(self):
        assert self.exporter.is_connected is False


class TestAlertNotifier:
    def setup_method(self):
        self.notifier = AlertNotifier(
            email_enabled=False,
            webhook_enabled=False,
            min_severity="high",
        )

    @pytest.mark.asyncio
    async def test_notify_below_threshold(self):
        alert = {"severity": "low", "title": "Low alert"}
        result = await self.notifier.notify(alert)
        assert result["email"] is False
        assert result["webhook"] is False

    @pytest.mark.asyncio
    async def test_notify_at_threshold(self):
        alert = {"severity": "high", "title": "High alert"}
        # Channels are disabled, so results will be False
        result = await self.notifier.notify(alert)
        assert isinstance(result, dict)

    @pytest.mark.asyncio
    async def test_notify_critical(self):
        alert = {"severity": "critical", "title": "Critical alert"}
        result = await self.notifier.notify(alert)
        assert isinstance(result, dict)

    def test_rate_limiting(self):
        notifier = AlertNotifier(rate_limit_per_minute=3)
        for _ in range(3):
            assert notifier._check_rate_limit() is True
        assert notifier._check_rate_limit() is False

    def test_email_format_text(self, sample_alert_data):
        text = self.notifier._format_email_text(sample_alert_data)
        assert "NetShield Alert" in text
        assert "192.168.1.100" in text
        assert "HIGH" in text.upper()

    def test_email_format_html(self, sample_alert_data):
        html = self.notifier._format_email_html(sample_alert_data)
        assert "<div" in html
        assert "NetShield Alert" in html
        assert "192.168.1.100" in html


class TestReportGenerator:
    def setup_method(self):
        self.generator = ReportGenerator()

    def test_generate_text_report(self, multiple_alerts):
        report = self.generator.generate(multiple_alerts, format="text")
        assert "NETSHIELD INCIDENT REPORT" in report
        assert "Total Alerts: 10" in report
        assert "RECOMMENDATIONS" in report

    def test_generate_html_report(self, multiple_alerts):
        report = self.generator.generate(multiple_alerts, format="html")
        assert "<html>" in report
        assert "NetShield Incident Report" in report
        assert "Critical" in report

    def test_generate_with_custom_id(self, multiple_alerts):
        report = self.generator.generate(
            multiple_alerts, report_id="RPT-TEST-001", format="text"
        )
        assert "RPT-TEST-001" in report

    def test_generate_json_report(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        assert isinstance(result, dict)
        assert "total_alerts" in result
        assert result["total_alerts"] == 10
        assert "severity_counts" in result
        assert "recommendations" in result

    def test_severity_counts(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        counts = result["severity_counts"]
        assert counts["critical"] == 1
        assert counts["high"] == 2
        assert counts["medium"] == 3

    def test_recommendations_for_u2r(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        recs = result["recommendations"]
        # Should have privilege escalation recommendation
        assert any("privilege escalation" in r.lower() for r in recs)

    def test_recommendations_for_dos(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        recs = result["recommendations"]
        assert any("ddos" in r.lower() or "rate limit" in r.lower() for r in recs)

    def test_empty_alerts(self):
        report = self.generator.generate([], format="text")
        assert "Total Alerts: 0" in report

    def test_top_sources(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        assert len(result["top_sources"]) > 0
        assert "ip" in result["top_sources"][0]
        assert "count" in result["top_sources"][0]

    def test_timeline(self, multiple_alerts):
        result = self.generator.generate_json(multiple_alerts)
        assert isinstance(result["timeline"], list)

    def test_port_to_service(self):
        assert self.generator._port_to_service(22) == "SSH"
        assert self.generator._port_to_service(80) == "HTTP"
        assert self.generator._port_to_service(443) == "HTTPS"
        assert self.generator._port_to_service(99999) == "port-99999"
        assert self.generator._port_to_service(None) == "unknown"
