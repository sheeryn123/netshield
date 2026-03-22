"""Threat management API endpoints."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_db, get_current_user
from app.models.threat import ThreatEvent, ThreatIntelligence
from app.models.user import User
from app.schemas.threat import (
    ThreatEventResponse,
    ThreatStatsResponse,
    ThreatIntelligenceCreate,
    ThreatIntelligenceResponse,
)

router = APIRouter()


@router.get("/events", response_model=List[ThreatEventResponse])
async def list_threat_events(
    threat_type: Optional[str] = None,
    src_ip: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    min_confidence: Optional[float] = Query(None, ge=0.0, le=1.0),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Query threat events with filtering."""
    query = select(ThreatEvent)

    if threat_type:
        query = query.where(ThreatEvent.threat_type == threat_type)
    if src_ip:
        query = query.where(ThreatEvent.src_ip == src_ip)
    if start_time:
        query = query.where(ThreatEvent.timestamp >= start_time)
    if end_time:
        query = query.where(ThreatEvent.timestamp <= end_time)
    if min_confidence is not None:
        query = query.where(ThreatEvent.confidence >= min_confidence)

    query = query.order_by(desc(ThreatEvent.timestamp)).offset(offset).limit(limit)
    result = await db.execute(query)
    events = result.scalars().all()
    return [ThreatEventResponse.model_validate(e) for e in events]


@router.get("/events/{event_id}", response_model=ThreatEventResponse)
async def get_threat_event(
    event_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve a single threat event."""
    result = await db.execute(
        select(ThreatEvent).where(ThreatEvent.id == event_id)
    )
    event = result.scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat event not found")
    return ThreatEventResponse.model_validate(event)


@router.get("/stats", response_model=ThreatStatsResponse)
async def threat_stats(
    hours: int = Query(24, ge=1, le=168),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return threat statistics and trends."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    prev_since = since - timedelta(hours=hours)

    # Total and by type
    type_counts = await db.execute(
        select(ThreatEvent.threat_type, func.count(ThreatEvent.id))
        .where(ThreatEvent.timestamp >= since)
        .group_by(ThreatEvent.threat_type)
    )
    by_type = dict(type_counts.all())
    total = sum(by_type.values())

    # Previous period for trend
    prev_count_result = await db.execute(
        select(func.count(ThreatEvent.id))
        .where(ThreatEvent.timestamp >= prev_since)
        .where(ThreatEvent.timestamp < since)
    )
    prev_total = prev_count_result.scalar() or 0

    if total > prev_total * 1.1:
        trend = "increasing"
    elif total < prev_total * 0.9:
        trend = "decreasing"
    else:
        trend = "stable"

    # By hour
    hourly_result = await db.execute(
        select(
            func.date_trunc("hour", ThreatEvent.timestamp).label("hour"),
            func.count(ThreatEvent.id).label("count"),
        )
        .where(ThreatEvent.timestamp >= since)
        .group_by("hour")
        .order_by("hour")
    )
    by_hour = [{"hour": str(row.hour), "count": row.count} for row in hourly_result.all()]

    # Top sources
    top_src = await db.execute(
        select(ThreatEvent.src_ip, func.count(ThreatEvent.id).label("count"))
        .where(ThreatEvent.timestamp >= since)
        .group_by(ThreatEvent.src_ip)
        .order_by(desc("count"))
        .limit(10)
    )
    top_sources = [{"ip": row.src_ip, "count": row.count} for row in top_src.all()]

    # Top targets
    top_dst = await db.execute(
        select(ThreatEvent.dst_ip, func.count(ThreatEvent.id).label("count"))
        .where(ThreatEvent.timestamp >= since)
        .where(ThreatEvent.dst_ip.isnot(None))
        .group_by(ThreatEvent.dst_ip)
        .order_by(desc("count"))
        .limit(10)
    )
    top_targets = [{"ip": row.dst_ip, "count": row.count} for row in top_dst.all()]

    # Average confidence
    avg_conf = await db.execute(
        select(func.avg(ThreatEvent.confidence))
        .where(ThreatEvent.timestamp >= since)
    )
    avg_confidence = round(avg_conf.scalar() or 0.0, 4)

    return ThreatStatsResponse(
        total_threats=total,
        by_type=by_type,
        by_hour=by_hour,
        top_sources=top_sources,
        top_targets=top_targets,
        avg_confidence=avg_confidence,
        trend=trend,
    )


# ---- Threat Intelligence ----

@router.get("/intel", response_model=List[ThreatIntelligenceResponse])
async def list_intel(
    indicator_type: Optional[str] = None,
    is_active: Optional[bool] = True,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List threat intelligence indicators."""
    query = select(ThreatIntelligence)
    if indicator_type:
        query = query.where(ThreatIntelligence.indicator_type == indicator_type)
    if is_active is not None:
        query = query.where(ThreatIntelligence.is_active == is_active)
    query = query.order_by(desc(ThreatIntelligence.created_at)).offset(offset).limit(limit)

    result = await db.execute(query)
    items = result.scalars().all()
    return [ThreatIntelligenceResponse.model_validate(i) for i in items]


@router.post("/intel", response_model=ThreatIntelligenceResponse, status_code=status.HTTP_201_CREATED)
async def create_intel(
    payload: ThreatIntelligenceCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Add a threat intelligence indicator."""
    ti = ThreatIntelligence(
        indicator_type=payload.indicator_type,
        indicator_value=payload.indicator_value,
        threat_type=payload.threat_type,
        severity=payload.severity,
        source=payload.source,
        description=payload.description,
        expires_at=payload.expires_at,
    )
    db.add(ti)
    await db.flush()
    await db.refresh(ti)
    return ThreatIntelligenceResponse.model_validate(ti)


@router.delete("/intel/{intel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_intel(
    intel_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a threat intelligence indicator."""
    result = await db.execute(
        select(ThreatIntelligence).where(ThreatIntelligence.id == intel_id)
    )
    ti = result.scalar_one_or_none()
    if ti is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found")
    await db.delete(ti)
    await db.flush()
