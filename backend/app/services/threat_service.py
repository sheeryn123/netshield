"""Threat event management and analysis service."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat import ThreatEvent, ThreatIntelligence
import structlog

logger = structlog.get_logger(__name__)


class ThreatService:
    """Manage threat events and threat intelligence lookups."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def record_threat(
        self,
        threat_type: str,
        src_ip: str,
        confidence: float,
        dst_ip: Optional[str] = None,
        sub_type: Optional[str] = None,
        model_version: Optional[str] = None,
        features: Optional[Dict[str, Any]] = None,
        flow_id: Optional[str] = None,
        alert_id: Optional[str] = None,
    ) -> ThreatEvent:
        """Record a new threat event."""
        event = ThreatEvent(
            timestamp=datetime.now(timezone.utc),
            threat_type=threat_type,
            sub_type=sub_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            confidence=confidence,
            model_version=model_version,
            features=features,
            flow_id=flow_id,
            alert_id=alert_id,
        )
        self.db.add(event)
        await self.db.flush()
        await self.db.refresh(event)

        logger.info(
            "threat_recorded",
            threat_type=threat_type,
            src_ip=src_ip,
            confidence=confidence,
        )
        return event

    async def check_threat_intel(self, ip: str) -> List[ThreatIntelligence]:
        """Check if an IP address matches any active threat intelligence indicators."""
        now = datetime.now(timezone.utc)
        result = await self.db.execute(
            select(ThreatIntelligence)
            .where(ThreatIntelligence.indicator_type == "ip")
            .where(ThreatIntelligence.indicator_value == ip)
            .where(ThreatIntelligence.is_active.is_(True))
            .where(
                (ThreatIntelligence.expires_at.is_(None))
                | (ThreatIntelligence.expires_at > now)
            )
        )
        return list(result.scalars().all())

    async def get_threat_timeline(
        self, hours: int = 24, interval: str = "hour"
    ) -> List[Dict[str, Any]]:
        """Generate a threat timeline grouped by the specified interval."""
        from datetime import timedelta

        since = datetime.now(timezone.utc) - timedelta(hours=hours)

        result = await self.db.execute(
            select(
                func.date_trunc(interval, ThreatEvent.timestamp).label("period"),
                ThreatEvent.threat_type,
                func.count(ThreatEvent.id).label("count"),
            )
            .where(ThreatEvent.timestamp >= since)
            .group_by("period", ThreatEvent.threat_type)
            .order_by("period")
        )

        timeline = []
        for row in result.all():
            timeline.append({
                "period": str(row.period),
                "threat_type": row.threat_type,
                "count": row.count,
            })
        return timeline

    async def get_source_reputation(self, ip: str) -> Dict[str, Any]:
        """Build a reputation profile for a source IP."""
        # Count threats from this IP
        threat_count_result = await self.db.execute(
            select(func.count(ThreatEvent.id))
            .where(ThreatEvent.src_ip == ip)
        )
        threat_count = threat_count_result.scalar() or 0

        # Threat types from this IP
        type_result = await self.db.execute(
            select(ThreatEvent.threat_type, func.count(ThreatEvent.id).label("count"))
            .where(ThreatEvent.src_ip == ip)
            .group_by(ThreatEvent.threat_type)
            .order_by(desc("count"))
        )
        threat_types = {row.threat_type: row.count for row in type_result.all()}

        # Average confidence
        avg_conf_result = await self.db.execute(
            select(func.avg(ThreatEvent.confidence))
            .where(ThreatEvent.src_ip == ip)
        )
        avg_confidence = round(avg_conf_result.scalar() or 0.0, 4)

        # Check threat intel
        intel_matches = await self.check_threat_intel(ip)

        # Calculate risk score (0-100)
        risk_score = min(100, threat_count * 5 + len(intel_matches) * 20)

        return {
            "ip": ip,
            "threat_count": threat_count,
            "threat_types": threat_types,
            "avg_confidence": avg_confidence,
            "intel_matches": len(intel_matches),
            "risk_score": risk_score,
            "risk_level": (
                "critical" if risk_score >= 80
                else "high" if risk_score >= 60
                else "medium" if risk_score >= 30
                else "low"
            ),
        }

    async def correlate_threats(
        self, src_ip: str, time_window_minutes: int = 60
    ) -> List[ThreatEvent]:
        """Find related threats from the same source within a time window."""
        from datetime import timedelta

        since = datetime.now(timezone.utc) - timedelta(minutes=time_window_minutes)
        result = await self.db.execute(
            select(ThreatEvent)
            .where(ThreatEvent.src_ip == src_ip)
            .where(ThreatEvent.timestamp >= since)
            .order_by(desc(ThreatEvent.timestamp))
            .limit(50)
        )
        return list(result.scalars().all())
