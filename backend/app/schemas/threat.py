"""Threat-related Pydantic schemas."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ThreatEventResponse(BaseModel):
    id: int
    timestamp: datetime
    threat_type: str
    sub_type: Optional[str] = None
    src_ip: str
    dst_ip: Optional[str] = None
    confidence: float
    model_version: Optional[str] = None
    features: Optional[Dict[str, Any]] = None
    flow_id: Optional[str] = None
    alert_id: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ThreatStatsResponse(BaseModel):
    total_threats: int
    by_type: Dict[str, int]
    by_hour: List[Dict[str, Any]]
    top_sources: List[Dict[str, Any]]
    top_targets: List[Dict[str, Any]]
    avg_confidence: float
    trend: str  # "increasing", "decreasing", "stable"


class ThreatIntelligenceCreate(BaseModel):
    indicator_type: str = Field(..., pattern=r"^(ip|domain|hash|url|email)$")
    indicator_value: str = Field(..., max_length=255)
    threat_type: Optional[str] = Field(None, max_length=64)
    severity: Optional[str] = Field(None, pattern=r"^(critical|high|medium|low|info)$")
    source: Optional[str] = Field(None, max_length=128)
    description: Optional[str] = None
    expires_at: Optional[datetime] = None


class ThreatIntelligenceResponse(BaseModel):
    id: int
    indicator_type: str
    indicator_value: str
    threat_type: Optional[str] = None
    severity: Optional[str] = None
    source: Optional[str] = None
    description: Optional[str] = None
    is_active: bool
    expires_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ThreatQueryParams(BaseModel):
    threat_type: Optional[str] = None
    src_ip: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    min_confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)
