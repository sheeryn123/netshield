"""
Network flow analyzer.

Groups packets into bidirectional flows and computes flow-level
statistics used for both ML features and traffic analytics.
"""

import hashlib
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import structlog

logger = structlog.get_logger(__name__)


class Flow:
    """Represents a single bidirectional network flow."""

    __slots__ = [
        "flow_id", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "start_time", "last_time", "fwd_packets", "bwd_packets",
        "fwd_bytes", "bwd_bytes", "fwd_pkt_sizes", "bwd_pkt_sizes",
        "fwd_iat", "bwd_iat", "tcp_flags_fwd", "tcp_flags_bwd",
        "last_fwd_time", "last_bwd_time", "fin_count", "syn_count",
        "rst_count", "psh_count", "ack_count", "urg_count",
        "active_start", "active_times", "idle_times",
    ]

    def __init__(
        self,
        flow_id: str,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: int,
        timestamp: float,
    ):
        self.flow_id = flow_id
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.start_time = timestamp
        self.last_time = timestamp

        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.fwd_pkt_sizes: List[int] = []
        self.bwd_pkt_sizes: List[int] = []
        self.fwd_iat: List[float] = []
        self.bwd_iat: List[float] = []
        self.tcp_flags_fwd: List[int] = []
        self.tcp_flags_bwd: List[int] = []

        self.last_fwd_time = timestamp
        self.last_bwd_time = timestamp

        self.fin_count = 0
        self.syn_count = 0
        self.rst_count = 0
        self.psh_count = 0
        self.ack_count = 0
        self.urg_count = 0

        self.active_start = timestamp
        self.active_times: List[float] = []
        self.idle_times: List[float] = []

    @property
    def duration(self) -> float:
        return max(self.last_time - self.start_time, 0.0)

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    def add_packet(
        self,
        src_ip: str,
        packet_size: int,
        timestamp: float,
        tcp_flags: Optional[int] = None,
    ) -> None:
        """Record a packet belonging to this flow."""
        is_forward = src_ip == self.src_ip

        # Idle/active tracking
        gap = timestamp - self.last_time
        if gap > 1.0:  # 1 second idle threshold
            self.idle_times.append(gap)
            if self.last_time > self.active_start:
                self.active_times.append(self.last_time - self.active_start)
            self.active_start = timestamp

        self.last_time = timestamp

        if is_forward:
            self.fwd_packets += 1
            self.fwd_bytes += packet_size
            self.fwd_pkt_sizes.append(packet_size)
            iat = timestamp - self.last_fwd_time
            self.fwd_iat.append(iat)
            self.last_fwd_time = timestamp
            if tcp_flags is not None:
                self.tcp_flags_fwd.append(tcp_flags)
        else:
            self.bwd_packets += 1
            self.bwd_bytes += packet_size
            self.bwd_pkt_sizes.append(packet_size)
            iat = timestamp - self.last_bwd_time
            self.bwd_iat.append(iat)
            self.last_bwd_time = timestamp
            if tcp_flags is not None:
                self.tcp_flags_bwd.append(tcp_flags)

        # Count TCP flags
        if tcp_flags is not None:
            if tcp_flags & 0x01:
                self.fin_count += 1
            if tcp_flags & 0x02:
                self.syn_count += 1
            if tcp_flags & 0x04:
                self.rst_count += 1
            if tcp_flags & 0x08:
                self.psh_count += 1
            if tcp_flags & 0x10:
                self.ack_count += 1
            if tcp_flags & 0x20:
                self.urg_count += 1

    def compute_features(self) -> Dict[str, float]:
        """Compute comprehensive flow-level features."""
        duration = self.duration

        # Packet size stats
        all_sizes = self.fwd_pkt_sizes + self.bwd_pkt_sizes
        fwd_sizes = self.fwd_pkt_sizes if self.fwd_pkt_sizes else [0]
        bwd_sizes = self.bwd_pkt_sizes if self.bwd_pkt_sizes else [0]

        # IAT stats
        all_iat = self.fwd_iat + self.bwd_iat
        fwd_iat = self.fwd_iat if self.fwd_iat else [0.0]
        bwd_iat = self.bwd_iat if self.bwd_iat else [0.0]

        features = {
            # Flow basics
            "flow_duration": duration,
            "total_fwd_packets": float(self.fwd_packets),
            "total_bwd_packets": float(self.bwd_packets),
            "total_fwd_bytes": float(self.fwd_bytes),
            "total_bwd_bytes": float(self.bwd_bytes),

            # Packet size features
            "fwd_packet_length_max": float(max(fwd_sizes)),
            "fwd_packet_length_min": float(min(fwd_sizes)),
            "fwd_packet_length_mean": float(np.mean(fwd_sizes)),
            "fwd_packet_length_std": float(np.std(fwd_sizes)),
            "bwd_packet_length_max": float(max(bwd_sizes)),
            "bwd_packet_length_min": float(min(bwd_sizes)),
            "bwd_packet_length_mean": float(np.mean(bwd_sizes)),
            "bwd_packet_length_std": float(np.std(bwd_sizes)),

            # Rate features
            "flow_bytes_per_s": self.total_bytes / max(duration, 0.001),
            "flow_packets_per_s": self.total_packets / max(duration, 0.001),

            # IAT features
            "flow_iat_mean": float(np.mean(all_iat)) if all_iat else 0.0,
            "flow_iat_std": float(np.std(all_iat)) if all_iat else 0.0,
            "flow_iat_max": float(max(all_iat)) if all_iat else 0.0,
            "flow_iat_min": float(min(all_iat)) if all_iat else 0.0,
            "fwd_iat_total": float(sum(fwd_iat)),
            "fwd_iat_mean": float(np.mean(fwd_iat)),
            "fwd_iat_std": float(np.std(fwd_iat)),
            "fwd_iat_max": float(max(fwd_iat)),
            "fwd_iat_min": float(min(fwd_iat)),
            "bwd_iat_total": float(sum(bwd_iat)),
            "bwd_iat_mean": float(np.mean(bwd_iat)),
            "bwd_iat_std": float(np.std(bwd_iat)),
            "bwd_iat_max": float(max(bwd_iat)),
            "bwd_iat_min": float(min(bwd_iat)),

            # TCP flags
            "fin_flag_count": float(self.fin_count),
            "syn_flag_count": float(self.syn_count),
            "rst_flag_count": float(self.rst_count),
            "psh_flag_count": float(self.psh_count),
            "ack_flag_count": float(self.ack_count),
            "urg_flag_count": float(self.urg_count),

            # Packet length stats (overall)
            "avg_packet_size": float(np.mean(all_sizes)) if all_sizes else 0.0,
            "packet_size_variance": float(np.var(all_sizes)) if all_sizes else 0.0,

            # Ratio features
            "down_up_ratio": (
                self.bwd_bytes / max(self.fwd_bytes, 1)
            ),
            "fwd_bytes_bulk_avg": (
                self.fwd_bytes / max(self.fwd_packets, 1)
            ),
            "bwd_bytes_bulk_avg": (
                self.bwd_bytes / max(self.bwd_packets, 1)
            ),

            # Active/Idle features
            "active_mean": float(np.mean(self.active_times)) if self.active_times else 0.0,
            "active_std": float(np.std(self.active_times)) if self.active_times else 0.0,
            "active_max": float(max(self.active_times)) if self.active_times else 0.0,
            "active_min": float(min(self.active_times)) if self.active_times else 0.0,
            "idle_mean": float(np.mean(self.idle_times)) if self.idle_times else 0.0,
            "idle_std": float(np.std(self.idle_times)) if self.idle_times else 0.0,
            "idle_max": float(max(self.idle_times)) if self.idle_times else 0.0,
            "idle_min": float(min(self.idle_times)) if self.idle_times else 0.0,
        }

        return features


class FlowAnalyzer:
    """
    Analyze network traffic at the flow level.

    Groups packets into bidirectional flows by 5-tuple and computes
    per-flow statistics. Supports configurable flow timeout for
    expiring inactive flows.
    """

    def __init__(self, flow_timeout: float = 120.0):
        self.flow_timeout = flow_timeout
        self.active_flows: Dict[str, Flow] = {}
        self.completed_flows: List[Flow] = []
        self._total_flows = 0

    def process_packet(self, packet_data: Dict[str, Any]) -> Optional[Flow]:
        """
        Process a packet and update or create its associated flow.

        Returns the flow object if it was updated/created.
        """
        flow_id = self._compute_flow_id(packet_data)
        if flow_id is None:
            return None

        timestamp = packet_data.get("timestamp")
        if isinstance(timestamp, datetime):
            ts = timestamp.timestamp()
        elif isinstance(timestamp, (int, float)):
            ts = float(timestamp)
        else:
            ts = time.time()

        pkt_size = packet_data.get("packet_size", 0)
        src_ip = packet_data.get("src_ip", "")
        tcp_flags = packet_data.get("tcp_flags")

        if flow_id in self.active_flows:
            flow = self.active_flows[flow_id]
            flow.add_packet(src_ip, pkt_size, ts, tcp_flags)
        else:
            flow = Flow(
                flow_id=flow_id,
                src_ip=src_ip,
                dst_ip=packet_data.get("dst_ip", ""),
                src_port=packet_data.get("src_port", 0) or 0,
                dst_port=packet_data.get("dst_port", 0) or 0,
                protocol=packet_data.get("protocol", 0),
                timestamp=ts,
            )
            flow.add_packet(src_ip, pkt_size, ts, tcp_flags)
            self.active_flows[flow_id] = flow
            self._total_flows += 1

        # Check for expired flows
        self._expire_flows(ts)

        return flow

    def process_packets(self, packets: List[Dict[str, Any]]) -> List[Flow]:
        """Process a batch of packets and return updated flows."""
        updated = []
        for pkt in packets:
            flow = self.process_packet(pkt)
            if flow is not None:
                updated.append(flow)
        return updated

    def get_flow_features(self, flow_id: str) -> Optional[Dict[str, float]]:
        """Compute features for a specific flow."""
        flow = self.active_flows.get(flow_id)
        if flow is None:
            return None
        return flow.compute_features()

    def get_all_flow_features(self) -> List[Dict[str, Any]]:
        """Compute features for all active flows."""
        results = []
        for flow in self.active_flows.values():
            features = flow.compute_features()
            features["flow_id"] = flow.flow_id
            features["src_ip"] = flow.src_ip
            features["dst_ip"] = flow.dst_ip
            features["src_port"] = flow.src_port
            features["dst_port"] = flow.dst_port
            features["protocol"] = flow.protocol
            results.append(features)
        return results

    def _expire_flows(self, current_time: float) -> None:
        """Move flows that have been idle beyond the timeout to completed."""
        expired_ids = []
        for fid, flow in self.active_flows.items():
            if current_time - flow.last_time > self.flow_timeout:
                expired_ids.append(fid)
                self.completed_flows.append(flow)

        for fid in expired_ids:
            del self.active_flows[fid]

        # Limit completed flow history
        if len(self.completed_flows) > 10000:
            self.completed_flows = self.completed_flows[-5000:]

    def _compute_flow_id(self, packet_data: Dict[str, Any]) -> Optional[str]:
        """Generate a bidirectional flow identifier."""
        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        if not src_ip or not dst_ip:
            return None

        src_port = packet_data.get("src_port", 0) or 0
        dst_port = packet_data.get("dst_port", 0) or 0
        protocol = packet_data.get("protocol", 0)

        # Sort endpoints for bidirectional matching
        endpoints = sorted([(src_ip, src_port), (dst_ip, dst_port)])
        raw = f"{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}-{protocol}"
        return hashlib.md5(raw.encode()).hexdigest()

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "active_flows": len(self.active_flows),
            "completed_flows": len(self.completed_flows),
            "total_flows": self._total_flows,
        }

    def reset(self) -> None:
        """Clear all flow state."""
        self.active_flows.clear()
        self.completed_flows.clear()
        self._total_flows = 0
