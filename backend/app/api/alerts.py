"""Alert management API endpoints."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_db, get_current_user
from app.models.alert import Alert, AlertRule
from app.models.user import User
from app.schemas.alert import (
    AlertCreate,
    AlertUpdate,
    AlertResponse,
    AlertRuleCreate,
    AlertRuleResponse,
    AlertSummary,
    AlertSeverityCounts,
)

router = APIRouter()


@router.get("", response_model=List[AlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    category: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    src_ip: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List alerts with filtering and pagination."""
    query = select(Alert)

    if severity:
        query = query.where(Alert.severity == severity)
    if status_filter:
        query = query.where(Alert.status == status_filter)
    if category:
        query = query.where(Alert.category == category)
    if start_time:
        query = query.where(Alert.timestamp >= start_time)
    if end_time:
        query = query.where(Alert.timestamp <= end_time)
    if src_ip:
        query = query.where(Alert.src_ip == src_ip)

    query = query.order_by(desc(Alert.timestamp)).offset(offset).limit(limit)
    result = await db.execute(query)
    alerts = result.scalars().all()
    return [AlertResponse.model_validate(a) for a in alerts]


@router.get("/summary", response_model=AlertSummary)
async def alert_summary(
    hours: int = Query(24, ge=1, le=168),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return alert summary statistics."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    # Total counts by status
    status_counts = await db.execute(
        select(Alert.status, func.count(Alert.id))
        .where(Alert.timestamp >= since)
        .group_by(Alert.status)
    )
    status_map = dict(status_counts.all())

    # Counts by severity
    severity_counts = await db.execute(
        select(Alert.severity, func.count(Alert.id))
        .where(Alert.timestamp >= since)
        .group_by(Alert.severity)
    )
    sev_map = dict(severity_counts.all())

    total = sum(status_map.values())

    # Recent alerts
    recent_result = await db.execute(
        select(Alert)
        .where(Alert.timestamp >= since)
        .order_by(desc(Alert.timestamp))
        .limit(10)
    )
    recent = recent_result.scalars().all()

    return AlertSummary(
        total=total,
        open=status_map.get("open", 0),
        investigating=status_map.get("investigating", 0),
        resolved=status_map.get("resolved", 0),
        by_severity=AlertSeverityCounts(
            critical=sev_map.get("critical", 0),
            high=sev_map.get("high", 0),
            medium=sev_map.get("medium", 0),
            low=sev_map.get("low", 0),
            info=sev_map.get("info", 0),
        ),
        recent=[AlertResponse.model_validate(a) for a in recent],
    )


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve a single alert by its UUID."""
    result = await db.execute(
        select(Alert).where(Alert.alert_id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return AlertResponse.model_validate(alert)


@router.post("", response_model=AlertResponse, status_code=status.HTTP_201_CREATED)
async def create_alert(
    payload: AlertCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Manually create an alert."""
    now = datetime.now(timezone.utc)
    alert = Alert(
        alert_id=str(uuid.uuid4()),
        severity=payload.severity,
        category=payload.category,
        title=payload.title,
        description=payload.description,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        src_port=payload.src_port,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        threat_type=payload.threat_type,
        confidence=payload.confidence,
        related_flow_id=payload.related_flow_id,
        raw_evidence=payload.raw_evidence,
        first_seen=now,
        last_seen=now,
    )
    db.add(alert)
    await db.flush()
    await db.refresh(alert)
    return AlertResponse.model_validate(alert)


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Update an alert's status, assignment, or resolution notes."""
    result = await db.execute(
        select(Alert).where(Alert.alert_id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    if payload.status is not None:
        alert.status = payload.status
        if payload.status == "resolved":
            alert.resolved_at = datetime.now(timezone.utc)
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to
    if payload.resolution_notes is not None:
        alert.resolution_notes = payload.resolution_notes
    if payload.severity is not None:
        alert.severity = payload.severity

    await db.flush()
    await db.refresh(alert)
    return AlertResponse.model_validate(alert)


@router.delete("/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alert(
    alert_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete an alert (admin only in production)."""
    result = await db.execute(
        select(Alert).where(Alert.alert_id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    await db.delete(alert)
    await db.flush()


# ---- Alert Rules ----

@router.get("/rules/list", response_model=List[AlertRuleResponse])
async def list_rules(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List all alert rules."""
    result = await db.execute(select(AlertRule).order_by(AlertRule.id))
    rules = result.scalars().all()
    return [AlertRuleResponse.model_validate(r) for r in rules]


@router.post("/rules", response_model=AlertRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_rule(
    payload: AlertRuleCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a new alert rule."""
    rule = AlertRule(
        name=payload.name,
        description=payload.description,
        is_active=payload.is_active,
        conditions=payload.conditions,
        severity=payload.severity,
        cooldown_seconds=payload.cooldown_seconds,
        created_by=current_user.id,
    )
    db.add(rule)
    await db.flush()
    await db.refresh(rule)
    return AlertRuleResponse.model_validate(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete an alert rule."""
    result = await db.execute(select(AlertRule).where(AlertRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    await db.delete(rule)
    await db.flush()
