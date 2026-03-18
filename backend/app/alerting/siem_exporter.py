"""
SIEM integration via syslog export.

Exports alerts in CEF (Common Event Format) and RFC 5424 syslog
format for integration with external SIEM platforms.
"""

import asyncio
import socket
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import structlog

from app.config import settings

logger = structlog.get_logger(__name__)

# CEF severity mapping (0-10)
CEF_SEVERITY_MAP = {
    "info": 1,
    "low": 3,
    "medium": 5,
    "high": 7,
    "critical": 10,
}

# Syslog facility and severity
SYSLOG_FACILITY = 4  # security/auth
SYSLOG_SEVERITY_MAP = {
    "critical": 2,  # Critical
    "high": 3,      # Error
    "medium": 4,    # Warning
    "low": 5,       # Notice
    "info": 6,      # Informational
}


class SIEMExporter:
    """
    Export alerts to external SIEM systems via syslog.

    Supports both UDP and TCP transport, and formats alerts
    in CEF and RFC 5424 syslog format.
    """

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        enabled: Optional[bool] = None,
    ):
        self.host = host or settings.ALERT_SIEM_HOST
        self.port = port or settings.ALERT_SIEM_PORT
        self.protocol = (protocol or settings.ALERT_SIEM_PROTOCOL).lower()
        self.enabled = enabled if enabled is not None else settings.ALERT_SIEM_ENABLED
        self._socket: Optional[socket.socket] = None
        self._connected = False

    def connect(self) -> bool:
        """Establish the syslog socket connection."""
        if not self.enabled:
            return False

        try:
            if self.protocol == "tcp":
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._socket.settimeout(5.0)
                self._socket.connect((self.host, self.port))
            else:
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            self._connected = True
            logger.info(
                "siem_connected",
                host=self.host,
                port=self.port,
                protocol=self.protocol,
            )
            return True

        except Exception as e:
            logger.error("siem_connection_failed", error=str(e))
            self._connected = False
            return False

    def export_alert(self, alert_data: Dict[str, Any]) -> bool:
        """
        Export a single alert to the SIEM.

        Sends both CEF and syslog formatted messages.
        """
        if not self.enabled or not self._connected:
            return False

        try:
            cef_message = self.format_cef(alert_data)
            self._send(cef_message)
            return True
        except Exception as e:
            logger.error("siem_export_failed", error=str(e))
            return False

    def format_cef(self, alert_data: Dict[str, Any]) -> str:
        """
        Format an alert as a CEF (Common Event Format) message.

        CEF format:
        CEF:Version|Device Vendor|Device Product|Device Version|
        Signature ID|Name|Severity|Extension
        """
        severity = alert_data.get("severity", "medium")
        cef_severity = CEF_SEVERITY_MAP.get(severity, 5)

        # Build extension fields
        extensions = []
        if alert_data.get("src_ip"):
            extensions.append(f"src={alert_data['src_ip']}")
        if alert_data.get("dst_ip"):
            extensions.append(f"dst={alert_data['dst_ip']}")
        if alert_data.get("src_port"):
            extensions.append(f"spt={alert_data['src_port']}")
        if alert_data.get("dst_port"):
            extensions.append(f"dpt={alert_data['dst_port']}")
        if alert_data.get("protocol"):
            extensions.append(f"proto={alert_data['protocol']}")
        if alert_data.get("confidence"):
            extensions.append(f"cfp1={alert_data['confidence']}")
            extensions.append("cfp1Label=Confidence")
        if alert_data.get("alert_id"):
            extensions.append(f"externalId={alert_data['alert_id']}")
        if alert_data.get("threat_type"):
            extensions.append(f"cat={alert_data['threat_type']}")

        timestamp = alert_data.get("timestamp", datetime.now(timezone.utc))
        if isinstance(timestamp, datetime):
            extensions.append(f"rt={timestamp.strftime('%b %d %Y %H:%M:%S')}")

        ext_str = " ".join(extensions)
        title = alert_data.get("title", "NetShield Alert")
        sig_id = alert_data.get("category", "unknown")

        return (
            f"CEF:0|NetShield|IDS|1.0|{sig_id}|{title}|{cef_severity}|{ext_str}"
        )

    def format_syslog(self, alert_data: Dict[str, Any]) -> str:
        """
        Format an alert as an RFC 5424 syslog message.
        """
        severity = alert_data.get("severity", "medium")
        syslog_severity = SYSLOG_SEVERITY_MAP.get(severity, 5)
        priority = SYSLOG_FACILITY * 8 + syslog_severity

        timestamp = alert_data.get("timestamp", datetime.now(timezone.utc))
        if isinstance(timestamp, datetime):
            ts_str = timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        else:
            ts_str = str(timestamp)

        hostname = "netshield"
        app_name = "netshield-ids"
        msg_id = alert_data.get("alert_id", "-")

        # Structured data
        sd_elements = []
        sd_params = []
        if alert_data.get("src_ip"):
            sd_params.append(f'srcIP="{alert_data["src_ip"]}"')
        if alert_data.get("dst_ip"):
            sd_params.append(f'dstIP="{alert_data["dst_ip"]}"')
        if alert_data.get("threat_type"):
            sd_params.append(f'threatType="{alert_data["threat_type"]}"')
        if alert_data.get("confidence"):
            sd_params.append(f'confidence="{alert_data["confidence"]}"')

        sd_str = "-"
        if sd_params:
            sd_str = f'[netshield@0 {" ".join(sd_params)}]'

        title = alert_data.get("title", "Alert")
        description = alert_data.get("description", "")
        msg = f"{title}: {description}" if description else title

        return f"<{priority}>1 {ts_str} {hostname} {app_name} - {msg_id} {sd_str} {msg}"

    def _send(self, message: str) -> None:
        """Send a raw message over the socket."""
        if self._socket is None:
            return

        encoded = message.encode("utf-8")
        if self.protocol == "tcp":
            # TCP requires message length framing
            self._socket.sendall(encoded + b"\n")
        else:
            self._socket.sendto(encoded, (self.host, self.port))

    def close(self) -> None:
        """Close the syslog connection."""
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:
                pass
            self._connected = False
            logger.info("siem_connection_closed")

    @property
    def is_connected(self) -> bool:
        return self._connected
