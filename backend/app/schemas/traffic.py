"""Traffic-related Pydantic schemas."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class TrafficRecordResponse(BaseModel):
    id: int
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: int
    protocol_name: Optional[str] = None
    packet_size: int
    payload_size: int = 0
    tcp_flags: Optional[int] = None
    ttl: Optional[int] = None
    prediction: Optional[str] = None
    confidence: Optional[float] = None
    is_anomaly: bool = False
    anomaly_score: Optional[float] = None
    flow_id: Optional[str] = None

    model_config = {"from_attributes": True}


class TrafficQueryParams(BaseModel):
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: Optional[str] = None
    prediction: Optional[str] = None
    is_anomaly: Optional[bool] = None
    min_confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)
    sort_by: str = Field("timestamp", pattern=r"^(timestamp|packet_size|confidence)$")
    sort_order: str = Field("desc", pattern=r"^(asc|desc)$")


class FlowRecordResponse(BaseModel):
    id: int
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: int
    start_time: datetime
    end_time: Optional[datetime] = None
    duration: Optional[float] = None
    total_packets: int
    total_bytes: int
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    bytes_per_second: Optional[float] = None
    packets_per_second: Optional[float] = None
    avg_packet_size: Optional[float] = None
    prediction: Optional[str] = None
    confidence: Optional[float] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ProtocolDistribution(BaseModel):
    protocol: str
    count: int
    percentage: float


class TrafficBatchResponse(BaseModel):
    records: List[TrafficRecordResponse]
    total: int
    page: int
    page_size: int


class PcapAnalysisRequest(BaseModel):
    filename: str


class PcapAnalysisResponse(BaseModel):
    filename: str
    total_packets: int
    duration: float
    protocols: List[ProtocolDistribution]
    threats_detected: int
    anomalies_detected: int
    predictions: Dict[str, int]
    top_talkers: List[Dict[str, Any]]
