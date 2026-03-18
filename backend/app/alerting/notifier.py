"""
Alert notification system.

Sends notifications via email and webhook when alerts
exceed configured severity thresholds.
"""

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog

from app.config import settings

logger = structlog.get_logger(__name__)


class AlertNotifier:
    """
    Multi-channel alert notification dispatcher.

    Supports email (SMTP) and webhook notifications with
    configurable severity thresholds and rate limiting.
    """

    def __init__(
        self,
        email_enabled: Optional[bool] = None,
        webhook_enabled: Optional[bool] = None,
        min_severity: str = "high",
        rate_limit_per_minute: int = 10,
    ):
        self.email_enabled = email_enabled if email_enabled is not None else settings.ALERT_EMAIL_ENABLED
        self.webhook_enabled = webhook_enabled if webhook_enabled is not None else settings.ALERT_WEBHOOK_ENABLED
        self.min_severity = min_severity
        self.rate_limit_per_minute = rate_limit_per_minute
        self._sent_count = 0
        self._last_reset = datetime.now(timezone.utc)
        self._severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    async def notify(self, alert_data: Dict[str, Any]) -> Dict[str, bool]:
        """
        Send notifications for an alert through all enabled channels.

        Returns a dict indicating success/failure per channel.
        """
        results = {"email": False, "webhook": False}

        # Check severity threshold
        severity = alert_data.get("severity", "info")
        if self._severity_order.get(severity, 0) < self._severity_order.get(self.min_severity, 0):
            return results

        # Rate limiting
        if not self._check_rate_limit():
            logger.warning("notification_rate_limited")
            return results

        tasks = []
        if self.email_enabled:
            tasks.append(("email", self._send_email(alert_data)))
        if self.webhook_enabled:
            tasks.append(("webhook", self._send_webhook(alert_data)))

        for channel, coro in tasks:
            try:
                results[channel] = await coro
            except Exception as e:
                logger.error(f"notification_{channel}_failed", error=str(e))

        return results

    async def _send_email(self, alert_data: Dict[str, Any]) -> bool:
        """Send an alert notification via email."""
        try:
            import aiosmtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart

            severity = alert_data.get("severity", "unknown").upper()
            title = alert_data.get("title", "NetShield Alert")

            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[NetShield] [{severity}] {title}"
            msg["From"] = settings.ALERT_EMAIL_FROM
            msg["To"] = settings.ALERT_EMAIL_TO

            # Plain text body
            text_body = self._format_email_text(alert_data)
            msg.attach(MIMEText(text_body, "plain"))

            # HTML body
            html_body = self._format_email_html(alert_data)
            msg.attach(MIMEText(html_body, "html"))

            await aiosmtplib.send(
                msg,
                hostname=settings.ALERT_EMAIL_SMTP_HOST,
                port=settings.ALERT_EMAIL_SMTP_PORT,
                start_tls=True,
                username=settings.ALERT_EMAIL_FROM,
                password=settings.ALERT_EMAIL_PASSWORD,
                timeout=10,
            )

            logger.info("email_notification_sent", to=settings.ALERT_EMAIL_TO)
            return True

        except ImportError:
            logger.warning("aiosmtplib_not_installed")
            return False
        except Exception as e:
            logger.error("email_send_failed", error=str(e))
            return False

    async def _send_webhook(self, alert_data: Dict[str, Any]) -> bool:
        """Send an alert notification via webhook."""
        try:
            import aiohttp

            payload = {
                "event": "alert",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "alert": {
                    "id": alert_data.get("alert_id"),
                    "severity": alert_data.get("severity"),
                    "category": alert_data.get("category"),
                    "title": alert_data.get("title"),
                    "description": alert_data.get("description"),
                    "src_ip": alert_data.get("src_ip"),
                    "dst_ip": alert_data.get("dst_ip"),
                    "threat_type": alert_data.get("threat_type"),
                    "confidence": alert_data.get("confidence"),
                },
            }

            async with aiohttp.ClientSession() as session:
                async with session.post(
                    settings.ALERT_WEBHOOK_URL,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                    headers={"Content-Type": "application/json"},
                ) as response:
                    if response.status < 300:
                        logger.info(
                            "webhook_notification_sent",
                            url=settings.ALERT_WEBHOOK_URL,
                            status=response.status,
                        )
                        return True
                    else:
                        logger.warning(
                            "webhook_non_2xx",
                            status=response.status,
                        )
                        return False

        except ImportError:
            logger.warning("aiohttp_not_installed")
            return False
        except Exception as e:
            logger.error("webhook_send_failed", error=str(e))
            return False

    def _check_rate_limit(self) -> bool:
        """Return True if under the rate limit."""
        now = datetime.now(timezone.utc)
        if (now - self._last_reset).total_seconds() >= 60:
            self._sent_count = 0
            self._last_reset = now

        if self._sent_count >= self.rate_limit_per_minute:
            return False

        self._sent_count += 1
        return True

    def _format_email_text(self, alert_data: Dict[str, Any]) -> str:
        """Format alert as plain text for email."""
        lines = [
            f"NetShield Alert: {alert_data.get('title', 'Unknown')}",
            f"Severity: {alert_data.get('severity', 'unknown').upper()}",
            f"Category: {alert_data.get('category', 'unknown')}",
            f"Threat Type: {alert_data.get('threat_type', 'unknown')}",
            f"Confidence: {alert_data.get('confidence', 0):.1%}",
            "",
            f"Source: {alert_data.get('src_ip', 'unknown')}:{alert_data.get('src_port', '')}",
            f"Destination: {alert_data.get('dst_ip', 'unknown')}:{alert_data.get('dst_port', '')}",
            f"Protocol: {alert_data.get('protocol', 'unknown')}",
            "",
            f"Description: {alert_data.get('description', 'No description')}",
            "",
            f"Alert ID: {alert_data.get('alert_id', 'N/A')}",
            f"Time: {alert_data.get('timestamp', 'N/A')}",
        ]
        return "\n".join(lines)

    def _format_email_html(self, alert_data: Dict[str, Any]) -> str:
        """Format alert as HTML for email."""
        severity = alert_data.get("severity", "unknown")
        color_map = {
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#d97706",
            "low": "#2563eb",
            "info": "#6b7280",
        }
        color = color_map.get(severity, "#6b7280")

        return f"""
        <div style="font-family: sans-serif; max-width: 600px;">
            <div style="background: {color}; color: white; padding: 16px; border-radius: 8px 8px 0 0;">
                <h2 style="margin: 0;">NetShield Alert</h2>
                <p style="margin: 4px 0 0 0; opacity: 0.9;">{severity.upper()} - {alert_data.get('category', '')}</p>
            </div>
            <div style="border: 1px solid #e5e7eb; padding: 16px; border-radius: 0 0 8px 8px;">
                <h3 style="margin-top: 0;">{alert_data.get('title', 'Alert')}</h3>
                <p>{alert_data.get('description', '')}</p>
                <table style="width: 100%; border-collapse: collapse;">
                    <tr><td style="padding: 4px 8px; font-weight: bold;">Source</td>
                        <td>{alert_data.get('src_ip', 'N/A')}:{alert_data.get('src_port', '')}</td></tr>
                    <tr><td style="padding: 4px 8px; font-weight: bold;">Destination</td>
                        <td>{alert_data.get('dst_ip', 'N/A')}:{alert_data.get('dst_port', '')}</td></tr>
                    <tr><td style="padding: 4px 8px; font-weight: bold;">Threat Type</td>
                        <td>{alert_data.get('threat_type', 'N/A')}</td></tr>
                    <tr><td style="padding: 4px 8px; font-weight: bold;">Confidence</td>
                        <td>{alert_data.get('confidence', 0):.1%}</td></tr>
                    <tr><td style="padding: 4px 8px; font-weight: bold;">Alert ID</td>
                        <td style="font-family: monospace;">{alert_data.get('alert_id', 'N/A')}</td></tr>
                </table>
            </div>
        </div>
        """
