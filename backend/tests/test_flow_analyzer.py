"""Tests for the flow analyzer module."""

import pytest
from datetime import datetime, timezone

from app.capture.flow_analyzer import FlowAnalyzer, Flow


class TestFlow:
    def test_flow_creation(self):
        flow = Flow(
            flow_id="test-flow",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=50000,
            dst_port=80,
            protocol=6,
            timestamp=1000.0,
        )
        assert flow.flow_id == "test-flow"
        assert flow.total_packets == 0
        assert flow.total_bytes == 0
        assert flow.duration == 0.0

    def test_add_forward_packet(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.1", 500, 1001.0, tcp_flags=0x18)

        assert flow.fwd_packets == 1
        assert flow.fwd_bytes == 500
        assert flow.bwd_packets == 0

    def test_add_backward_packet(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.2", 300, 1001.0, tcp_flags=0x10)

        assert flow.bwd_packets == 1
        assert flow.bwd_bytes == 300
        assert flow.fwd_packets == 0

    def test_duration(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.1", 100, 1005.0)
        assert flow.duration == pytest.approx(5.0, abs=0.01)

    def test_total_packets_and_bytes(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.1", 500, 1001.0)
        flow.add_packet("10.0.0.2", 300, 1002.0)
        flow.add_packet("10.0.0.1", 200, 1003.0)

        assert flow.total_packets == 3
        assert flow.total_bytes == 1000
        assert flow.fwd_packets == 2
        assert flow.bwd_packets == 1

    def test_tcp_flag_counting(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.1", 100, 1001.0, tcp_flags=0x02)  # SYN
        flow.add_packet("10.0.0.2", 100, 1002.0, tcp_flags=0x12)  # SYN+ACK
        flow.add_packet("10.0.0.1", 100, 1003.0, tcp_flags=0x10)  # ACK

        assert flow.syn_count == 2
        assert flow.ack_count == 2

    def test_compute_features(self):
        flow = Flow("f1", "10.0.0.1", "10.0.0.2", 50000, 80, 6, 1000.0)
        flow.add_packet("10.0.0.1", 500, 1001.0, tcp_flags=0x02)
        flow.add_packet("10.0.0.2", 300, 1002.0, tcp_flags=0x12)
        flow.add_packet("10.0.0.1", 200, 1003.0, tcp_flags=0x18)

        features = flow.compute_features()

        assert isinstance(features, dict)
        assert features["flow_duration"] == pytest.approx(3.0, abs=0.01)
        assert features["total_fwd_packets"] == 2
        assert features["total_bwd_packets"] == 1
        assert features["total_fwd_bytes"] == 700
        assert features["total_bwd_bytes"] == 300
        assert features["flow_bytes_per_s"] > 0
        assert features["syn_flag_count"] == 2
        assert features["avg_packet_size"] > 0


class TestFlowAnalyzer:
    def setup_method(self):
        self.analyzer = FlowAnalyzer(flow_timeout=10.0)

    def test_process_packet_creates_flow(self, sample_packet_data):
        flow = self.analyzer.process_packet(sample_packet_data)
        assert flow is not None
        assert len(self.analyzer.active_flows) == 1

    def test_same_flow_reused(self, sample_packet_data):
        self.analyzer.process_packet(sample_packet_data)
        self.analyzer.process_packet(sample_packet_data)
        assert len(self.analyzer.active_flows) == 1

    def test_different_flows(self):
        pkt1 = {
            "timestamp": 1000.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 50000, "dst_port": 80, "protocol": 6,
            "packet_size": 100,
        }
        pkt2 = {
            "timestamp": 1000.0, "src_ip": "10.0.0.3", "dst_ip": "10.0.0.4",
            "src_port": 50001, "dst_port": 443, "protocol": 6,
            "packet_size": 200,
        }
        self.analyzer.process_packet(pkt1)
        self.analyzer.process_packet(pkt2)
        assert len(self.analyzer.active_flows) == 2

    def test_bidirectional_flow_matching(self):
        pkt_fwd = {
            "timestamp": 1000.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 50000, "dst_port": 80, "protocol": 6,
            "packet_size": 100,
        }
        pkt_bwd = {
            "timestamp": 1001.0, "src_ip": "10.0.0.2", "dst_ip": "10.0.0.1",
            "src_port": 80, "dst_port": 50000, "protocol": 6,
            "packet_size": 200,
        }
        self.analyzer.process_packet(pkt_fwd)
        self.analyzer.process_packet(pkt_bwd)
        # Same flow (bidirectional)
        assert len(self.analyzer.active_flows) == 1

    def test_flow_expiration(self):
        pkt1 = {
            "timestamp": 1000.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 50000, "dst_port": 80, "protocol": 6,
            "packet_size": 100,
        }
        pkt2 = {
            "timestamp": 1020.0, "src_ip": "10.0.0.3", "dst_ip": "10.0.0.4",
            "src_port": 50001, "dst_port": 443, "protocol": 6,
            "packet_size": 200,
        }
        self.analyzer.process_packet(pkt1)
        self.analyzer.process_packet(pkt2)

        # Flow 1 should have expired (20s > 10s timeout)
        assert len(self.analyzer.active_flows) == 1
        assert len(self.analyzer.completed_flows) == 1

    def test_process_batch(self, sample_packets):
        flows = self.analyzer.process_packets(sample_packets)
        assert len(flows) == len(sample_packets)
        assert len(self.analyzer.active_flows) > 0

    def test_get_flow_features(self, sample_packet_data):
        flow = self.analyzer.process_packet(sample_packet_data)
        features = self.analyzer.get_flow_features(flow.flow_id)
        assert features is not None
        assert "flow_duration" in features

    def test_get_all_flow_features(self, sample_packets):
        self.analyzer.process_packets(sample_packets)
        all_features = self.analyzer.get_all_flow_features()
        assert len(all_features) > 0
        assert "flow_id" in all_features[0]

    def test_stats(self, sample_packets):
        self.analyzer.process_packets(sample_packets)
        stats = self.analyzer.stats
        assert "active_flows" in stats
        assert "total_flows" in stats
        assert stats["total_flows"] > 0

    def test_reset(self, sample_packets):
        self.analyzer.process_packets(sample_packets)
        self.analyzer.reset()
        assert len(self.analyzer.active_flows) == 0
        assert self.analyzer.stats["total_flows"] == 0

    def test_missing_ip_returns_none(self):
        pkt = {"timestamp": 1000.0, "packet_size": 100}
        flow = self.analyzer.process_packet(pkt)
        assert flow is None
