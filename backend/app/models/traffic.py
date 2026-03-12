"""Traffic and Flow ORM models."""

from datetime import datetime
from sqlalchemy import (
    BigInteger, Boolean, DateTime, Float, Integer, SmallInteger, String, func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class TrafficRecord(Base):
    __tablename__ = "traffic_records"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    protocol_name: Mapped[str | None] = mapped_column(String(16), nullable=True)
    packet_size: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_size: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    tcp_flags: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    ttl: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    features: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    prediction: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[bool] = mapped_column(
        Boolean, server_default="false", nullable=False
    )
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    def __repr__(self) -> str:
        return (
            f"<TrafficRecord(id={self.id}, src={self.src_ip}:{self.src_port} -> "
            f"dst={self.dst_ip}:{self.dst_port}, proto={self.protocol_name})>"
        )


class FlowRecord(Base):
    __tablename__ = "flow_records"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    flow_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    start_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    end_time: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_packets: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    total_bytes: Mapped[int] = mapped_column(BigInteger, server_default="0", nullable=False)
    fwd_packets: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    bwd_packets: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    fwd_bytes: Mapped[int] = mapped_column(BigInteger, server_default="0", nullable=False)
    bwd_bytes: Mapped[int] = mapped_column(BigInteger, server_default="0", nullable=False)
    bytes_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    packets_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    avg_packet_size: Mapped[float | None] = mapped_column(Float, nullable=True)
    flow_features: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    prediction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return (
            f"<FlowRecord(flow_id='{self.flow_id}', packets={self.total_packets}, "
            f"bytes={self.total_bytes})>"
        )
