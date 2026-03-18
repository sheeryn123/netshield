"""
Alert severity classification.

Determines alert severity (critical/high/medium/low/info) based on
threat type, confidence score, and contextual factors.
"""

from typing import Any, Dict

SEVERITY_LEVELS = ["info", "low", "medium", "high", "critical"]

# Base severity for each threat type
THREAT_BASE_SEVERITY = {
    "u2r": "critical",     # Privilege escalation is always severe
    "r2l": "high",         # Remote access attacks
    "dos": "high",         # Denial of service
    "probe": "medium",     # Reconnaissance / scanning
    "anomaly": "medium",   # Unknown anomaly
    "normal": "info",
}

# Well-known dangerous ports
CRITICAL_PORTS = {22, 23, 3389, 445, 135, 139}
HIGH_PORTS = {21, 25, 53, 110, 143, 3306, 5432, 6379, 27017}


class SeverityClassifier:
    """
    Classify alert severity based on multiple factors.

    Factors considered:
    - Threat type (base severity)
    - ML model confidence
    - Target port criticality
    - Payload size anomalies
    - Repeated attacks from the same source
    """

    def classify(
        self,
        threat_type: str,
        confidence: float,
        packet_data: Dict[str, Any],
        occurrence_count: int = 1,
    ) -> str:
        """
        Determine the severity level for a detected threat.

        Returns one of: critical, high, medium, low, info
        """
        # Start with base severity
        severity = THREAT_BASE_SEVERITY.get(threat_type.lower(), "medium")
        severity_score = SEVERITY_LEVELS.index(severity)

        # Adjust by confidence
        if confidence >= 0.95:
            severity_score = min(severity_score + 1, 4)
        elif confidence < 0.5:
            severity_score = max(severity_score - 1, 0)

        # Adjust by target port
        dst_port = packet_data.get("dst_port", 0) or 0
        if dst_port in CRITICAL_PORTS:
            severity_score = min(severity_score + 1, 4)
        elif dst_port in HIGH_PORTS:
            severity_score = min(severity_score + 1, 4)

        # Large payload to sensitive service
        payload_size = packet_data.get("payload_size", 0) or 0
        if payload_size > 10000 and threat_type in ("r2l", "u2r"):
            severity_score = min(severity_score + 1, 4)

        # Repeated attacks escalation
        if occurrence_count >= 100:
            severity_score = min(severity_score + 1, 4)
        elif occurrence_count >= 10:
            severity_score = min(severity_score + 1, 4)

        return SEVERITY_LEVELS[severity_score]

    def escalate(self, current_severity: str) -> str:
        """Escalate severity by one level."""
        idx = SEVERITY_LEVELS.index(current_severity)
        new_idx = min(idx + 1, len(SEVERITY_LEVELS) - 1)
        return SEVERITY_LEVELS[new_idx]

    def deescalate(self, current_severity: str) -> str:
        """De-escalate severity by one level."""
        idx = SEVERITY_LEVELS.index(current_severity)
        new_idx = max(idx - 1, 0)
        return SEVERITY_LEVELS[new_idx]

    @staticmethod
    def severity_to_numeric(severity: str) -> int:
        """Convert severity string to numeric value (0-4)."""
        try:
            return SEVERITY_LEVELS.index(severity)
        except ValueError:
            return 2  # Default to medium

    @staticmethod
    def is_actionable(severity: str) -> bool:
        """Return True if the severity warrants immediate action."""
        return severity in ("critical", "high")

    @staticmethod
    def get_response_time_sla(severity: str) -> int:
        """Return the recommended response time in minutes."""
        sla_map = {
            "critical": 5,
            "high": 15,
            "medium": 60,
            "low": 240,
            "info": 1440,
        }
        return sla_map.get(severity, 60)
