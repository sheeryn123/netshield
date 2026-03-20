"""Traffic data processing and persistence service."""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.traffic import TrafficRecord, FlowRecord
import structlog

logger = structlog.get_logger(__name__)

PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}


def generate_flow_id(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int) -> str:
    """Generate a deterministic flow identifier from the 5-tuple."""
    parts = sorted([(src_ip, src_port), (dst_ip, dst_port)])
    raw = f"{parts[0][0]}:{parts[0][1]}-{parts[1][0]}:{parts[1][1]}-{protocol}"
    return hashlib.md5(raw.encode()).hexdigest()


class TrafficService:
    """Manage storage and retrieval of traffic records."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def store_packet(self, packet_data: Dict[str, Any]) -> TrafficRecord:
        """Persist a single processed packet record."""
        protocol = packet_data.get("protocol", 0)
        protocol_name = packet_data.get("protocol_name") or PROTOCOL_MAP.get(protocol, "OTHER")

        src_port = packet_data.get("src_port") or 0
        dst_port = packet_data.get("dst_port") or 0

        flow_id = generate_flow_id(
            packet_data.get("src_ip", "0.0.0.0"),
            packet_data.get("dst_ip", "0.0.0.0"),
            src_port,
            dst_port,
            protocol,
        )

        record = TrafficRecord(
            timestamp=packet_data.get("timestamp", datetime.now(timezone.utc)),
            src_ip=packet_data.get("src_ip", "0.0.0.0"),
            dst_ip=packet_data.get("dst_ip", "0.0.0.0"),
            src_port=src_port or None,
            dst_port=dst_port or None,
            protocol=protocol,
            protocol_name=protocol_name,
            packet_size=packet_data.get("packet_size", 0),
            payload_size=packet_data.get("payload_size", 0),
            tcp_flags=packet_data.get("tcp_flags"),
            ttl=packet_data.get("ttl"),
            features=packet_data.get("features"),
            prediction=packet_data.get("prediction"),
            confidence=packet_data.get("confidence"),
            is_anomaly=packet_data.get("is_anomaly", False),
            anomaly_score=packet_data.get("anomaly_score"),
            flow_id=flow_id,
        )
        self.db.add(record)
        await self.db.flush()
        return record

    async def store_packets_batch(self, packets: List[Dict[str, Any]]) -> int:
        """Persist a batch of packet records efficiently."""
        records = []
        for pkt in packets:
            protocol = pkt.get("protocol", 0)
            protocol_name = pkt.get("protocol_name") or PROTOCOL_MAP.get(protocol, "OTHER")
            src_port = pkt.get("src_port") or 0
            dst_port = pkt.get("dst_port") or 0

            flow_id = generate_flow_id(
                pkt.get("src_ip", "0.0.0.0"),
                pkt.get("dst_ip", "0.0.0.0"),
                src_port, dst_port, protocol,
            )

            record = TrafficRecord(
                timestamp=pkt.get("timestamp", datetime.now(timezone.utc)),
                src_ip=pkt.get("src_ip", "0.0.0.0"),
                dst_ip=pkt.get("dst_ip", "0.0.0.0"),
                src_port=src_port or None,
                dst_port=dst_port or None,
                protocol=protocol,
                protocol_name=protocol_name,
                packet_size=pkt.get("packet_size", 0),
                payload_size=pkt.get("payload_size", 0),
                tcp_flags=pkt.get("tcp_flags"),
                ttl=pkt.get("ttl"),
                features=pkt.get("features"),
                prediction=pkt.get("prediction"),
                confidence=pkt.get("confidence"),
                is_anomaly=pkt.get("is_anomaly", False),
                anomaly_score=pkt.get("anomaly_score"),
                flow_id=flow_id,
            )
            records.append(record)

        self.db.add_all(records)
        await self.db.flush()
        logger.info("batch_stored", count=len(records))
        return len(records)

    async def update_flow(self, packet_data: Dict[str, Any]) -> FlowRecord:
        """Create or update a flow record based on packet data."""
        src_port = packet_data.get("src_port") or 0
        dst_port = packet_data.get("dst_port") or 0
        protocol = packet_data.get("protocol", 0)

        flow_id = generate_flow_id(
            packet_data.get("src_ip", "0.0.0.0"),
            packet_data.get("dst_ip", "0.0.0.0"),
            src_port, dst_port, protocol,
        )

        result = await self.db.execute(
            select(FlowRecord).where(FlowRecord.flow_id == flow_id)
        )
        flow = result.scalar_one_or_none()
        now = packet_data.get("timestamp", datetime.now(timezone.utc))
        pkt_size = packet_data.get("packet_size", 0)

        if flow is None:
            flow = FlowRecord(
                flow_id=flow_id,
                src_ip=packet_data.get("src_ip", "0.0.0.0"),
                dst_ip=packet_data.get("dst_ip", "0.0.0.0"),
                src_port=src_port or None,
                dst_port=dst_port or None,
                protocol=protocol,
                start_time=now,
                end_time=now,
                total_packets=1,
                total_bytes=pkt_size,
                fwd_packets=1,
                fwd_bytes=pkt_size,
            )
            self.db.add(flow)
        else:
            flow.end_time = now
            flow.total_packets += 1
            flow.total_bytes += pkt_size

            # Determine direction by comparing to stored src_ip
            if packet_data.get("src_ip") == flow.src_ip:
                flow.fwd_packets += 1
                flow.fwd_bytes += pkt_size
            else:
                flow.bwd_packets += 1
                flow.bwd_bytes += pkt_size

            # Compute derived stats
            if flow.start_time and flow.end_time:
                duration = (flow.end_time - flow.start_time).total_seconds()
                flow.duration = duration
                if duration > 0:
                    flow.bytes_per_second = flow.total_bytes / duration
                    flow.packets_per_second = flow.total_packets / duration
            if flow.total_packets > 0:
                flow.avg_packet_size = flow.total_bytes / flow.total_packets

        await self.db.flush()
        return flow

    async def get_top_talkers(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Return the top source IPs by packet count."""
        result = await self.db.execute(
            select(
                TrafficRecord.src_ip,
                func.count(TrafficRecord.id).label("packet_count"),
                func.sum(TrafficRecord.packet_size).label("total_bytes"),
            )
            .group_by(TrafficRecord.src_ip)
            .order_by(func.count(TrafficRecord.id).desc())
            .limit(limit)
        )
        return [
            {"ip": row.src_ip, "packets": row.packet_count, "bytes": row.total_bytes}
            for row in result.all()
        ]
