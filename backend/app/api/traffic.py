"""Traffic data API endpoints."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, asc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_db, get_current_user
from app.models.traffic import TrafficRecord, FlowRecord
from app.models.user import User
from app.schemas.traffic import (
    TrafficRecordResponse,
    FlowRecordResponse,
    ProtocolDistribution,
    TrafficBatchResponse,
)

router = APIRouter()


@router.get("/packets", response_model=TrafficBatchResponse)
async def list_packets(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    prediction: Optional[str] = None,
    is_anomaly: Optional[bool] = None,
    min_confidence: Optional[float] = Query(None, ge=0.0, le=1.0),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    sort_by: str = Query("timestamp"),
    sort_order: str = Query("desc"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Query traffic records with filtering, sorting, and pagination."""
    query = select(TrafficRecord)

    if start_time:
        query = query.where(TrafficRecord.timestamp >= start_time)
    if end_time:
        query = query.where(TrafficRecord.timestamp <= end_time)
    if src_ip:
        query = query.where(TrafficRecord.src_ip == src_ip)
    if dst_ip:
        query = query.where(TrafficRecord.dst_ip == dst_ip)
    if protocol:
        query = query.where(TrafficRecord.protocol_name == protocol.upper())
    if prediction:
        query = query.where(TrafficRecord.prediction == prediction)
    if is_anomaly is not None:
        query = query.where(TrafficRecord.is_anomaly == is_anomaly)
    if min_confidence is not None:
        query = query.where(TrafficRecord.confidence >= min_confidence)

    # Count total matching records
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    # Sorting
    sort_column = getattr(TrafficRecord, sort_by, TrafficRecord.timestamp)
    order_func = desc if sort_order == "desc" else asc
    query = query.order_by(order_func(sort_column))

    # Pagination
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)

    result = await db.execute(query)
    records = result.scalars().all()

    return TrafficBatchResponse(
        records=[TrafficRecordResponse.model_validate(r) for r in records],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/packets/{packet_id}", response_model=TrafficRecordResponse)
async def get_packet(
    packet_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve a single traffic record by ID."""
    result = await db.execute(
        select(TrafficRecord).where(TrafficRecord.id == packet_id)
    )
    record = result.scalar_one_or_none()
    if record is None:
        from fastapi import HTTPException, status
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Packet not found")
    return TrafficRecordResponse.model_validate(record)


@router.get("/flows", response_model=List[FlowRecordResponse])
async def list_flows(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    prediction: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Query flow records with filtering and pagination."""
    query = select(FlowRecord)

    if start_time:
        query = query.where(FlowRecord.start_time >= start_time)
    if end_time:
        query = query.where(FlowRecord.start_time <= end_time)
    if src_ip:
        query = query.where(FlowRecord.src_ip == src_ip)
    if dst_ip:
        query = query.where(FlowRecord.dst_ip == dst_ip)
    if prediction:
        query = query.where(FlowRecord.prediction == prediction)

    query = query.order_by(desc(FlowRecord.start_time)).offset(offset).limit(limit)
    result = await db.execute(query)
    flows = result.scalars().all()
    return [FlowRecordResponse.model_validate(f) for f in flows]


@router.get("/flows/{flow_id}", response_model=FlowRecordResponse)
async def get_flow(
    flow_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve a single flow record by flow_id."""
    result = await db.execute(
        select(FlowRecord).where(FlowRecord.flow_id == flow_id)
    )
    flow = result.scalar_one_or_none()
    if flow is None:
        from fastapi import HTTPException, status
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found")
    return FlowRecordResponse.model_validate(flow)


@router.get("/protocols", response_model=List[ProtocolDistribution])
async def protocol_distribution(
    hours: int = Query(24, ge=1, le=168),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return protocol distribution over the specified time window."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    query = (
        select(
            TrafficRecord.protocol_name,
            func.count().label("count"),
        )
        .where(TrafficRecord.timestamp >= since)
        .where(TrafficRecord.protocol_name.isnot(None))
        .group_by(TrafficRecord.protocol_name)
        .order_by(desc("count"))
    )

    result = await db.execute(query)
    rows = result.all()
    total = sum(row.count for row in rows) or 1

    return [
        ProtocolDistribution(
            protocol=row.protocol_name or "UNKNOWN",
            count=row.count,
            percentage=round(row.count / total * 100, 2),
        )
        for row in rows
    ]


@router.get("/stats")
async def traffic_stats(
    hours: int = Query(24, ge=1, le=168),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return aggregate traffic statistics."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    result = await db.execute(
        select(
            func.count(TrafficRecord.id).label("total_packets"),
            func.coalesce(func.sum(TrafficRecord.packet_size), 0).label("total_bytes"),
            func.count(TrafficRecord.id).filter(TrafficRecord.is_anomaly.is_(True)).label("anomalies"),
            func.count(TrafficRecord.id).filter(
                TrafficRecord.prediction.notin_(["normal", None])
            ).label("threats"),
            func.count(func.distinct(TrafficRecord.src_ip)).label("unique_sources"),
            func.count(func.distinct(TrafficRecord.dst_ip)).label("unique_destinations"),
        ).where(TrafficRecord.timestamp >= since)
    )
    row = result.one()

    elapsed_seconds = max(hours * 3600, 1)
    return {
        "total_packets": row.total_packets,
        "total_bytes": row.total_bytes,
        "anomalies": row.anomalies,
        "threats": row.threats,
        "unique_sources": row.unique_sources,
        "unique_destinations": row.unique_destinations,
        "packets_per_second": round(row.total_packets / elapsed_seconds, 2),
        "bytes_per_second": round(row.total_bytes / elapsed_seconds, 2),
        "time_window_hours": hours,
    }
