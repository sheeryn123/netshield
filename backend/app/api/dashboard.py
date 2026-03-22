"""Dashboard API endpoints for aggregated statistics."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_db, get_current_user, get_redis
from app.models.traffic import TrafficRecord, FlowRecord
from app.models.alert import Alert
from app.models.threat import ThreatEvent
from app.models.user import User
from app.schemas.dashboard import (
    DashboardStats,
    TrafficSummary,
    ProtocolCount,
    HourlyTraffic,
    ThreatTypeCount,
    TopTalker,
    ModelMetrics,
)

router = APIRouter()


@router.get("/stats", response_model=DashboardStats)
async def dashboard_stats(
    hours: int = Query(24, ge=1, le=168),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return comprehensive dashboard statistics."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    # --- Traffic Summary ---
    traffic_agg = await db.execute(
        select(
            func.count(TrafficRecord.id).label("total_packets"),
            func.coalesce(func.sum(TrafficRecord.packet_size), 0).label("total_bytes"),
            func.count(func.distinct(TrafficRecord.src_ip)).label("unique_sources"),
            func.count(func.distinct(TrafficRecord.dst_ip)).label("unique_destinations"),
        ).where(TrafficRecord.timestamp >= since)
    )
    t = traffic_agg.one()
    elapsed = max(hours * 3600, 1)

    # Active flows
    active_flows_result = await db.execute(
        select(func.count(FlowRecord.id))
        .where(FlowRecord.start_time >= since)
    )
    active_flows = active_flows_result.scalar() or 0

    # Protocol distribution
    proto_result = await db.execute(
        select(TrafficRecord.protocol_name, func.count().label("count"))
        .where(TrafficRecord.timestamp >= since)
        .where(TrafficRecord.protocol_name.isnot(None))
        .group_by(TrafficRecord.protocol_name)
        .order_by(desc("count"))
        .limit(10)
    )
    proto_rows = proto_result.all()
    proto_total = sum(r.count for r in proto_rows) or 1
    protocol_distribution = [
        ProtocolCount(
            protocol=r.protocol_name,
            count=r.count,
            percentage=round(r.count / proto_total * 100, 2),
        )
        for r in proto_rows
    ]

    # Hourly traffic
    hourly_result = await db.execute(
        select(
            func.date_trunc("hour", TrafficRecord.timestamp).label("hour"),
            func.count(TrafficRecord.id).label("total"),
            func.count(TrafficRecord.id).filter(
                TrafficRecord.prediction.notin_(["normal", None])
            ).label("threats"),
            func.count(TrafficRecord.id).filter(
                TrafficRecord.is_anomaly.is_(True)
            ).label("anomalies"),
        )
        .where(TrafficRecord.timestamp >= since)
        .group_by("hour")
        .order_by("hour")
    )
    hourly_traffic = [
        HourlyTraffic(
            hour=str(r.hour),
            total_packets=r.total,
            threats=r.threats,
            anomalies=r.anomalies,
        )
        for r in hourly_result.all()
    ]

    traffic_summary = TrafficSummary(
        total_packets=t.total_packets,
        total_bytes=t.total_bytes,
        packets_per_second=round(t.total_packets / elapsed, 2),
        bytes_per_second=round(t.total_bytes / elapsed, 2),
        active_flows=active_flows,
        unique_sources=t.unique_sources,
        unique_destinations=t.unique_destinations,
        protocol_distribution=protocol_distribution,
        hourly_traffic=hourly_traffic,
    )

    # --- Threat Summary ---
    threat_type_result = await db.execute(
        select(ThreatEvent.threat_type, func.count().label("count"))
        .where(ThreatEvent.timestamp >= since)
        .group_by(ThreatEvent.threat_type)
        .order_by(desc("count"))
    )
    threat_rows = threat_type_result.all()
    threat_total = sum(r.count for r in threat_rows) or 1
    top_threats = [
        ThreatTypeCount(
            threat_type=r.threat_type,
            count=r.count,
            percentage=round(r.count / threat_total * 100, 2),
        )
        for r in threat_rows
    ]

    threat_summary = {
        "total": sum(r.count for r in threat_rows),
        "by_type": {r.threat_type: r.count for r in threat_rows},
    }

    # --- Alert Summary ---
    alert_status_result = await db.execute(
        select(Alert.status, func.count().label("count"))
        .where(Alert.timestamp >= since)
        .group_by(Alert.status)
    )
    alert_status_map = dict(alert_status_result.all())

    alert_sev_result = await db.execute(
        select(Alert.severity, func.count().label("count"))
        .where(Alert.timestamp >= since)
        .group_by(Alert.severity)
    )
    alert_sev_map = dict(alert_sev_result.all())

    alert_summary = {
        "total": sum(alert_status_map.values()),
        "by_status": alert_status_map,
        "by_severity": alert_sev_map,
    }

    # --- Top Talkers ---
    top_talkers_result = await db.execute(
        select(
            TrafficRecord.src_ip,
            func.count(TrafficRecord.id).label("packet_count"),
            func.coalesce(func.sum(TrafficRecord.packet_size), 0).label("byte_count"),
            func.count(TrafficRecord.id).filter(
                TrafficRecord.prediction.notin_(["normal", None])
            ).label("threat_count"),
        )
        .where(TrafficRecord.timestamp >= since)
        .group_by(TrafficRecord.src_ip)
        .order_by(desc("packet_count"))
        .limit(10)
    )
    top_talkers = [
        TopTalker(
            ip=r.src_ip,
            packet_count=r.packet_count,
            byte_count=r.byte_count,
            threat_count=r.threat_count,
        )
        for r in top_talkers_result.all()
    ]

    # --- Model Metrics (from app state or defaults) ---
    model_metrics = [
        ModelMetrics(
            model_name="Ensemble (XGBoost + RF)",
            version="1.0.0",
            accuracy=0.0,
            precision=0.0,
            recall=0.0,
            f1_score=0.0,
            predictions_today=0,
            avg_inference_time_ms=0.0,
        ),
        ModelMetrics(
            model_name="Autoencoder",
            version="1.0.0",
            accuracy=0.0,
            precision=0.0,
            recall=0.0,
            f1_score=0.0,
            predictions_today=0,
            avg_inference_time_ms=0.0,
        ),
    ]

    return DashboardStats(
        traffic=traffic_summary,
        threat_summary=threat_summary,
        alert_summary=alert_summary,
        top_threats=top_threats,
        top_talkers=top_talkers,
        geo_attacks=[],
        model_metrics=model_metrics,
        system_health={
            "database": "connected",
            "redis": "connected",
            "kafka": "unknown",
            "capture": "idle",
        },
    )
