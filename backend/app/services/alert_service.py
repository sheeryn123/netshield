"""Alert management business logic."""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert, AlertRule
from app.alerting.severity_classifier import SeverityClassifier
from app.alerting.aggregator import AlertAggregator
import structlog

logger = structlog.get_logger(__name__)


class AlertService:
    """Create, manage, and query alerts."""

    def __init__(self, db: AsyncSession):
        self.db = db
        self.severity_classifier = SeverityClassifier()
        self.aggregator = AlertAggregator()

    async def create_alert_from_prediction(
        self,
        prediction: str,
        confidence: float,
        packet_data: Dict[str, Any],
        features: Optional[Dict[str, Any]] = None,
    ) -> Optional[Alert]:
        """
        Create an alert based on an ML prediction.
        Returns None if the alert is suppressed by aggregation.
        """
        if prediction == "normal":
            return None

        severity = self.severity_classifier.classify(
            threat_type=prediction,
            confidence=confidence,
            packet_data=packet_data,
        )

        # Build aggregation key for deduplication
        agg_key = self.aggregator.build_key(
            threat_type=prediction,
            src_ip=packet_data.get("src_ip", ""),
            dst_ip=packet_data.get("dst_ip", ""),
        )

        # Check for existing aggregated alert
        existing = await self.db.execute(
            select(Alert)
            .where(Alert.aggregation_key == agg_key)
            .where(Alert.status.in_(["open", "investigating"]))
            .order_by(desc(Alert.last_seen))
            .limit(1)
        )
        existing_alert = existing.scalar_one_or_none()

        now = datetime.now(timezone.utc)

        if existing_alert and self.aggregator.should_aggregate(existing_alert, now):
            existing_alert.occurrence_count += 1
            existing_alert.last_seen = now
            existing_alert.confidence = max(
                existing_alert.confidence or 0, confidence
            )
            # Escalate severity if occurrences exceed threshold
            if existing_alert.occurrence_count >= 10 and existing_alert.severity != "critical":
                existing_alert.severity = self.severity_classifier.escalate(
                    existing_alert.severity
                )
            await self.db.flush()
            logger.info(
                "alert_aggregated",
                alert_id=existing_alert.alert_id,
                count=existing_alert.occurrence_count,
            )
            return existing_alert

        # Create new alert
        category = self._categorize_threat(prediction)
        title = self._generate_title(prediction, packet_data)
        description = self._generate_description(prediction, confidence, packet_data)

        alert = Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=now,
            severity=severity,
            category=category,
            title=title,
            description=description,
            src_ip=packet_data.get("src_ip"),
            dst_ip=packet_data.get("dst_ip"),
            src_port=packet_data.get("src_port"),
            dst_port=packet_data.get("dst_port"),
            protocol=packet_data.get("protocol_name"),
            threat_type=prediction,
            confidence=confidence,
            related_flow_id=packet_data.get("flow_id"),
            raw_evidence=features,
            aggregation_key=agg_key,
            first_seen=now,
            last_seen=now,
        )
        self.db.add(alert)
        await self.db.flush()
        await self.db.refresh(alert)

        logger.info(
            "alert_created",
            alert_id=alert.alert_id,
            severity=severity,
            threat_type=prediction,
        )
        return alert

    async def create_anomaly_alert(
        self,
        anomaly_score: float,
        packet_data: Dict[str, Any],
    ) -> Optional[Alert]:
        """Create an alert for an anomaly detection."""
        if anomaly_score < 0.85:
            return None

        severity = "high" if anomaly_score > 0.95 else "medium"
        now = datetime.now(timezone.utc)

        alert = Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=now,
            severity=severity,
            category="anomaly",
            title=f"Anomalous traffic detected from {packet_data.get('src_ip', 'unknown')}",
            description=(
                f"Traffic anomaly detected with score {anomaly_score:.3f}. "
                f"Source: {packet_data.get('src_ip')}:{packet_data.get('src_port')} -> "
                f"Destination: {packet_data.get('dst_ip')}:{packet_data.get('dst_port')}"
            ),
            src_ip=packet_data.get("src_ip"),
            dst_ip=packet_data.get("dst_ip"),
            src_port=packet_data.get("src_port"),
            dst_port=packet_data.get("dst_port"),
            protocol=packet_data.get("protocol_name"),
            threat_type="anomaly",
            confidence=anomaly_score,
            related_flow_id=packet_data.get("flow_id"),
            first_seen=now,
            last_seen=now,
        )
        self.db.add(alert)
        await self.db.flush()
        await self.db.refresh(alert)
        return alert

    async def get_active_rules(self) -> List[AlertRule]:
        """Retrieve all active alert rules."""
        result = await self.db.execute(
            select(AlertRule).where(AlertRule.is_active.is_(True))
        )
        return list(result.scalars().all())

    async def evaluate_rules(
        self, packet_data: Dict[str, Any], features: Dict[str, Any]
    ) -> List[Alert]:
        """Evaluate packet data against all active rules and generate alerts."""
        rules = await self.get_active_rules()
        generated_alerts = []

        for rule in rules:
            if self._evaluate_conditions(rule.conditions, packet_data, features):
                now = datetime.now(timezone.utc)
                alert = Alert(
                    alert_id=str(uuid.uuid4()),
                    timestamp=now,
                    severity=rule.severity,
                    category="rule",
                    title=f"Rule triggered: {rule.name}",
                    description=rule.description,
                    src_ip=packet_data.get("src_ip"),
                    dst_ip=packet_data.get("dst_ip"),
                    src_port=packet_data.get("src_port"),
                    dst_port=packet_data.get("dst_port"),
                    protocol=packet_data.get("protocol_name"),
                    raw_evidence=features,
                    first_seen=now,
                    last_seen=now,
                )
                self.db.add(alert)
                generated_alerts.append(alert)

        if generated_alerts:
            await self.db.flush()

        return generated_alerts

    def _evaluate_conditions(
        self,
        conditions: Dict[str, Any],
        packet_data: Dict[str, Any],
        features: Dict[str, Any],
    ) -> bool:
        """Evaluate rule conditions against packet data."""
        for field, constraint in conditions.items():
            value = packet_data.get(field) or features.get(field)
            if value is None:
                return False

            if isinstance(constraint, dict):
                op = constraint.get("op", "eq")
                target = constraint.get("value")
                if op == "eq" and value != target:
                    return False
                elif op == "ne" and value == target:
                    return False
                elif op == "gt" and not (isinstance(value, (int, float)) and value > target):
                    return False
                elif op == "lt" and not (isinstance(value, (int, float)) and value < target):
                    return False
                elif op == "in" and value not in target:
                    return False
            else:
                if value != constraint:
                    return False

        return True

    def _categorize_threat(self, prediction: str) -> str:
        categories = {
            "dos": "denial_of_service",
            "probe": "reconnaissance",
            "r2l": "remote_access",
            "u2r": "privilege_escalation",
        }
        return categories.get(prediction, "unknown")

    def _generate_title(self, prediction: str, packet_data: Dict[str, Any]) -> str:
        titles = {
            "dos": "Denial of Service Attack Detected",
            "probe": "Network Probe/Scan Detected",
            "r2l": "Remote to Local Attack Detected",
            "u2r": "User to Root Privilege Escalation Detected",
        }
        base = titles.get(prediction, f"Threat Detected: {prediction}")
        src = packet_data.get("src_ip", "unknown")
        return f"{base} from {src}"

    def _generate_description(
        self, prediction: str, confidence: float, packet_data: Dict[str, Any]
    ) -> str:
        return (
            f"Threat type '{prediction}' detected with {confidence:.1%} confidence. "
            f"Source: {packet_data.get('src_ip', 'unknown')}:{packet_data.get('src_port', '')} -> "
            f"Destination: {packet_data.get('dst_ip', 'unknown')}:{packet_data.get('dst_port', '')} "
            f"Protocol: {packet_data.get('protocol_name', 'unknown')}"
        )
