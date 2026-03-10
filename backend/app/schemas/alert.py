"""Alert-related Pydantic schemas."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AlertCreate(BaseModel):
    severity: str = Field(..., pattern=r"^(critical|high|medium|low|info)$")
    category: str = Field(..., max_length=32)
    title: str = Field(..., max_length=255)
    description: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    threat_type: Optional[str] = None
    confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    related_flow_id: Optional[str] = None
    raw_evidence: Optional[Dict[str, Any]] = None


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(None, pattern=r"^(open|investigating|resolved|false_positive|escalated)$")
    assigned_to: Optional[int] = None
    resolution_notes: Optional[str] = None
    severity: Optional[str] = Field(None, pattern=r"^(critical|high|medium|low|info)$")


class AlertResponse(BaseModel):
    id: int
    alert_id: str
    timestamp: datetime
    severity: str
    category: str
    title: str
    description: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    threat_type: Optional[str] = None
    confidence: Optional[float] = None
    status: str
    assigned_to: Optional[int] = None
    resolved_at: Optional[datetime] = None
    resolution_notes: Optional[str] = None
    related_flow_id: Optional[str] = None
    raw_evidence: Optional[Dict[str, Any]] = None
    occurrence_count: int = 1
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertRuleCreate(BaseModel):
    name: str = Field(..., max_length=128)
    description: Optional[str] = None
    is_active: bool = True
    conditions: Dict[str, Any]
    severity: str = Field(..., pattern=r"^(critical|high|medium|low|info)$")
    cooldown_seconds: int = Field(300, ge=0, le=86400)


class AlertRuleResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    is_active: bool
    conditions: Dict[str, Any]
    severity: str
    cooldown_seconds: int
    created_by: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertQueryParams(BaseModel):
    severity: Optional[str] = None
    status: Optional[str] = None
    category: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    src_ip: Optional[str] = None
    limit: int = Field(50, ge=1, le=500)
    offset: int = Field(0, ge=0)


class AlertSeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class AlertSummary(BaseModel):
    total: int
    open: int
    investigating: int
    resolved: int
    by_severity: AlertSeverityCounts
    recent: List[AlertResponse]
