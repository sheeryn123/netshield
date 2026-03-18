"""
Incident report generation.

Generates structured incident reports from alerts and related
traffic data for compliance and investigation purposes.
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from jinja2 import Template
import structlog

logger = structlog.get_logger(__name__)

REPORT_TEMPLATE = """
================================================================================
                        NETSHIELD INCIDENT REPORT
================================================================================
Report ID: {{ report_id }}
Generated: {{ generated_at }}
Period: {{ period_start }} to {{ period_end }}
================================================================================

1. EXECUTIVE SUMMARY
--------------------
Total Alerts: {{ total_alerts }}
Critical: {{ severity_counts.critical }}  |  High: {{ severity_counts.high }}
Medium: {{ severity_counts.medium }}  |  Low: {{ severity_counts.low }}
Status: {{ status_summary }}

2. THREAT OVERVIEW
------------------
{% for threat in top_threats %}
- {{ threat.type }}: {{ threat.count }} occurrences ({{ threat.percentage }}%)
{% endfor %}

3. TOP ATTACK SOURCES
---------------------
{% for source in top_sources %}
- {{ source.ip }}: {{ source.count }} alerts (Risk: {{ source.risk_level }})
{% endfor %}

4. TOP TARGETS
--------------
{% for target in top_targets %}
- {{ target.ip }}:{{ target.port }} ({{ target.service }}): {{ target.count }} attacks
{% endfor %}

5. CRITICAL ALERTS DETAIL
--------------------------
{% for alert in critical_alerts %}
[{{ alert.severity | upper }}] {{ alert.title }}
  Time: {{ alert.timestamp }}
  Source: {{ alert.src_ip }}:{{ alert.src_port }} -> {{ alert.dst_ip }}:{{ alert.dst_port }}
  Type: {{ alert.threat_type }} | Confidence: {{ alert.confidence }}
  Status: {{ alert.status }}
  {% if alert.description %}Description: {{ alert.description }}{% endif %}

{% endfor %}

6. TIMELINE
-----------
{% for entry in timeline %}
{{ entry.time }}: {{ entry.event }} ({{ entry.count }} events)
{% endfor %}

7. RECOMMENDATIONS
------------------
{% for rec in recommendations %}
- {{ rec }}
{% endfor %}

================================================================================
                          END OF REPORT
================================================================================
"""

HTML_REPORT_TEMPLATE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>NetShield Incident Report - {{ report_id }}</title>
<style>
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 40px; color: #1f2937; }
h1 { color: #111827; border-bottom: 3px solid #2563eb; padding-bottom: 8px; }
h2 { color: #374151; margin-top: 32px; }
.header { background: #1e40af; color: white; padding: 24px; border-radius: 8px; margin-bottom: 24px; }
.header h1 { color: white; border: none; margin: 0; }
.summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin: 16px 0; }
.stat-card { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; text-align: center; }
.stat-value { font-size: 2em; font-weight: bold; }
.critical { color: #dc2626; }
.high { color: #ea580c; }
.medium { color: #d97706; }
.low { color: #2563eb; }
table { width: 100%; border-collapse: collapse; margin: 16px 0; }
th, td { padding: 8px 12px; border: 1px solid #e5e7eb; text-align: left; }
th { background: #f3f4f6; font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.85em; font-weight: 600; }
.badge-critical { background: #fef2f2; color: #dc2626; }
.badge-high { background: #fff7ed; color: #ea580c; }
.badge-medium { background: #fffbeb; color: #d97706; }
</style>
</head>
<body>
<div class="header">
<h1>NetShield Incident Report</h1>
<p>Report ID: {{ report_id }} | Generated: {{ generated_at }}</p>
<p>Period: {{ period_start }} to {{ period_end }}</p>
</div>
<h2>Executive Summary</h2>
<div class="summary-grid">
<div class="stat-card"><div class="stat-value">{{ total_alerts }}</div><div>Total Alerts</div></div>
<div class="stat-card"><div class="stat-value critical">{{ severity_counts.critical }}</div><div>Critical</div></div>
<div class="stat-card"><div class="stat-value high">{{ severity_counts.high }}</div><div>High</div></div>
<div class="stat-card"><div class="stat-value medium">{{ severity_counts.medium }}</div><div>Medium</div></div>
</div>
<h2>Threat Overview</h2>
<table>
<tr><th>Threat Type</th><th>Count</th><th>Percentage</th></tr>
{% for threat in top_threats %}
<tr><td>{{ threat.type }}</td><td>{{ threat.count }}</td><td>{{ threat.percentage }}%</td></tr>
{% endfor %}
</table>
<h2>Top Attack Sources</h2>
<table>
<tr><th>Source IP</th><th>Alert Count</th><th>Risk Level</th></tr>
{% for source in top_sources %}
<tr><td>{{ source.ip }}</td><td>{{ source.count }}</td><td><span class="badge badge-{{ source.risk_level }}">{{ source.risk_level }}</span></td></tr>
{% endfor %}
</table>
<h2>Critical Alerts</h2>
<table>
<tr><th>Time</th><th>Severity</th><th>Title</th><th>Source</th><th>Type</th><th>Confidence</th></tr>
{% for alert in critical_alerts %}
<tr>
<td>{{ alert.timestamp }}</td>
<td><span class="badge badge-{{ alert.severity }}">{{ alert.severity }}</span></td>
<td>{{ alert.title }}</td>
<td>{{ alert.src_ip }}</td>
<td>{{ alert.threat_type }}</td>
<td>{{ alert.confidence }}</td>
</tr>
{% endfor %}
</table>
<h2>Recommendations</h2>
<ul>
{% for rec in recommendations %}
<li>{{ rec }}</li>
{% endfor %}
</ul>
</body>
</html>"""


class ReportGenerator:
    """Generate incident reports from alert and traffic data."""

    def __init__(self):
        self._text_template = Template(REPORT_TEMPLATE)
        self._html_template = Template(HTML_REPORT_TEMPLATE)

    def generate(
        self,
        alerts: List[Dict[str, Any]],
        report_id: str = "",
        period_start: Optional[datetime] = None,
        period_end: Optional[datetime] = None,
        format: str = "text",
    ) -> str:
        """
        Generate an incident report.

        Parameters
        ----------
        alerts : list of alert dicts
        report_id : optional report identifier
        period_start : start of the reporting period
        period_end : end of the reporting period
        format : "text" or "html"

        Returns
        -------
        str : the rendered report
        """
        if not report_id:
            report_id = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"

        now = datetime.now(timezone.utc)
        if period_start is None:
            period_start = min(
                (a.get("timestamp", now) for a in alerts), default=now
            )
        if period_end is None:
            period_end = now

        context = self._build_context(alerts, report_id, period_start, period_end)

        if format == "html":
            return self._html_template.render(**context)
        return self._text_template.render(**context)

    def _build_context(
        self,
        alerts: List[Dict[str, Any]],
        report_id: str,
        period_start: datetime,
        period_end: datetime,
    ) -> Dict[str, Any]:
        """Build the template context from alert data."""
        total = len(alerts)

        # Severity counts
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for a in alerts:
            sev = a.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Status summary
        statuses = {}
        for a in alerts:
            s = a.get("status", "open")
            statuses[s] = statuses.get(s, 0) + 1
        status_parts = [f"{v} {k}" for k, v in statuses.items()]
        status_summary = ", ".join(status_parts) if status_parts else "No alerts"

        # Top threats
        threat_counts: Dict[str, int] = {}
        for a in alerts:
            t = a.get("threat_type", "unknown")
            threat_counts[t] = threat_counts.get(t, 0) + 1

        top_threats = sorted(
            [
                {
                    "type": t,
                    "count": c,
                    "percentage": round(c / max(total, 1) * 100, 1),
                }
                for t, c in threat_counts.items()
            ],
            key=lambda x: x["count"],
            reverse=True,
        )[:10]

        # Top sources
        source_counts: Dict[str, int] = {}
        for a in alerts:
            src = a.get("src_ip", "unknown")
            source_counts[src] = source_counts.get(src, 0) + 1

        top_sources = sorted(
            [
                {
                    "ip": ip,
                    "count": count,
                    "risk_level": (
                        "critical" if count >= 50
                        else "high" if count >= 20
                        else "medium" if count >= 5
                        else "low"
                    ),
                }
                for ip, count in source_counts.items()
            ],
            key=lambda x: x["count"],
            reverse=True,
        )[:10]

        # Top targets
        target_counts: Dict[str, Dict[str, Any]] = {}
        for a in alerts:
            dst = a.get("dst_ip", "unknown")
            port = a.get("dst_port", 0)
            key = f"{dst}:{port}"
            if key not in target_counts:
                target_counts[key] = {
                    "ip": dst,
                    "port": port,
                    "service": self._port_to_service(port),
                    "count": 0,
                }
            target_counts[key]["count"] += 1

        top_targets = sorted(
            target_counts.values(), key=lambda x: x["count"], reverse=True
        )[:10]

        # Critical alerts detail
        critical_alerts = sorted(
            [a for a in alerts if a.get("severity") in ("critical", "high")],
            key=lambda x: x.get("timestamp", ""),
            reverse=True,
        )[:20]

        # Timeline
        timeline = self._build_timeline(alerts)

        # Recommendations
        recommendations = self._generate_recommendations(
            alerts, severity_counts, top_sources, top_threats
        )

        return {
            "report_id": report_id,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "period_start": period_start.strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(period_start, datetime) else str(period_start),
            "period_end": period_end.strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(period_end, datetime) else str(period_end),
            "total_alerts": total,
            "severity_counts": severity_counts,
            "status_summary": status_summary,
            "top_threats": top_threats,
            "top_sources": top_sources,
            "top_targets": top_targets,
            "critical_alerts": critical_alerts,
            "timeline": timeline,
            "recommendations": recommendations,
        }

    def _build_timeline(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Group alerts by hour for timeline display."""
        hourly: Dict[str, int] = {}
        for a in alerts:
            ts = a.get("timestamp")
            if isinstance(ts, datetime):
                hour_key = ts.strftime("%Y-%m-%d %H:00")
            elif isinstance(ts, str):
                hour_key = ts[:13] + ":00"
            else:
                continue
            hourly[hour_key] = hourly.get(hour_key, 0) + 1

        return [
            {"time": k, "event": "alerts", "count": v}
            for k, v in sorted(hourly.items())
        ]

    def _generate_recommendations(
        self,
        alerts: List[Dict[str, Any]],
        severity_counts: Dict[str, int],
        top_sources: List[Dict[str, Any]],
        top_threats: List[Dict[str, Any]],
    ) -> List[str]:
        """Generate actionable recommendations based on the alert data."""
        recs = []

        if severity_counts.get("critical", 0) > 0:
            recs.append(
                "IMMEDIATE: Investigate and remediate all critical alerts. "
                "Consider isolating affected systems."
            )

        # High-volume sources
        for src in top_sources[:3]:
            if src["count"] >= 20:
                recs.append(
                    f"Block or rate-limit traffic from {src['ip']} "
                    f"({src['count']} alerts, risk: {src['risk_level']})."
                )

        # Threat-specific recommendations
        threat_types = {t["type"] for t in top_threats}
        if "dos" in threat_types:
            recs.append(
                "Enable DDoS mitigation controls. Consider implementing "
                "rate limiting and traffic shaping on affected services."
            )
        if "probe" in threat_types:
            recs.append(
                "Reconnaissance activity detected. Review firewall rules "
                "and ensure unnecessary ports are closed."
            )
        if "r2l" in threat_types:
            recs.append(
                "Remote access attacks detected. Audit authentication "
                "mechanisms and enforce strong credential policies."
            )
        if "u2r" in threat_types:
            recs.append(
                "CRITICAL: Privilege escalation attempts detected. "
                "Immediately audit system permissions and patch vulnerabilities."
            )

        if not recs:
            recs.append("No critical issues detected. Continue monitoring.")

        return recs

    def _port_to_service(self, port: Optional[int]) -> str:
        """Map a port number to a service name."""
        service_map = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
            5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
        }
        if port is None:
            return "unknown"
        return service_map.get(port, f"port-{port}")

    def generate_json(
        self, alerts: List[Dict[str, Any]], report_id: str = ""
    ) -> Dict[str, Any]:
        """Generate the report as a structured JSON dict."""
        now = datetime.now(timezone.utc)
        context = self._build_context(alerts, report_id or "RPT-JSON", now, now)
        return context
