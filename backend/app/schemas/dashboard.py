"""Dashboard-related Pydantic schemas."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class ProtocolCount(BaseModel):
    protocol: str
    count: int
    percentage: float


class ThreatTypeCount(BaseModel):
    threat_type: str
    count: int
    percentage: float


class HourlyTraffic(BaseModel):
    hour: str
    total_packets: int
    threats: int
    anomalies: int


class TopTalker(BaseModel):
    ip: str
    packet_count: int
    byte_count: int
    threat_count: int


class GeoAttackData(BaseModel):
    src_ip: str
    dst_ip: str
    src_lat: Optional[float] = None
    src_lon: Optional[float] = None
    dst_lat: Optional[float] = None
    dst_lon: Optional[float] = None
    threat_type: str
    count: int


class TrafficSummary(BaseModel):
    total_packets: int
    total_bytes: int
    packets_per_second: float
    bytes_per_second: float
    active_flows: int
    unique_sources: int
    unique_destinations: int
    protocol_distribution: List[ProtocolCount]
    hourly_traffic: List[HourlyTraffic]


class ModelMetrics(BaseModel):
    model_name: str
    version: str
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    last_trained: Optional[datetime] = None
    predictions_today: int
    avg_inference_time_ms: float


class DashboardStats(BaseModel):
    traffic: TrafficSummary
    threat_summary: Dict[str, Any]
    alert_summary: Dict[str, Any]
    top_threats: List[ThreatTypeCount]
    top_talkers: List[TopTalker]
    geo_attacks: List[GeoAttackData]
    model_metrics: List[ModelMetrics]
    system_health: Dict[str, Any]


class LiveTrafficUpdate(BaseModel):
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    packet_size: int
    prediction: Optional[str] = None
    confidence: Optional[float] = None
    is_anomaly: bool = False
