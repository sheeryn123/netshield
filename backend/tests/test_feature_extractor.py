"""Tests for the network feature extraction module."""

import pytest
import numpy as np
from datetime import datetime, timezone

from app.ml.feature_extractor import (
    FeatureExtractor,
    ConnectionTracker,
    FEATURE_NAMES,
    NUM_FEATURES,
    PROTOCOL_TYPE_MAP,
    SERVICE_MAP,
)


class TestFeatureExtractor:
    def setup_method(self):
        self.extractor = FeatureExtractor(window_size=50)

    def test_extract_single_packet(self, sample_packet_data):
        features = self.extractor.extract_features(sample_packet_data)
        assert isinstance(features, np.ndarray)
        assert features.shape == (NUM_FEATURES,)
        assert features.dtype == np.float32

    def test_extract_batch(self, sample_packets):
        matrix = self.extractor.extract_batch(sample_packets)
        assert isinstance(matrix, np.ndarray)
        assert matrix.shape == (len(sample_packets), NUM_FEATURES)
        assert matrix.dtype == np.float32

    def test_extract_empty_batch(self):
        matrix = self.extractor.extract_batch([])
        assert matrix.shape == (0, NUM_FEATURES)

    def test_feature_names_count(self):
        assert len(FEATURE_NAMES) == NUM_FEATURES
        assert NUM_FEATURES == 41

    def test_get_feature_names(self):
        names = FeatureExtractor.get_feature_names()
        assert len(names) == 41
        assert "duration" in names
        assert "src_bytes" in names
        assert "dst_host_srv_rerror_rate" in names

    def test_protocol_type_encoding(self, sample_packet_data):
        features = self.extractor.extract_features(sample_packet_data)
        protocol_idx = FEATURE_NAMES.index("protocol_type")
        # TCP should map to 0
        assert features[protocol_idx] == PROTOCOL_TYPE_MAP["tcp"]

    def test_service_encoding(self, sample_packet_data):
        # Port 80 = http = 0
        features = self.extractor.extract_features(sample_packet_data)
        service_idx = FEATURE_NAMES.index("service")
        assert features[service_idx] == SERVICE_MAP["http"]

    def test_src_bytes(self, sample_packet_data):
        features = self.extractor.extract_features(sample_packet_data)
        src_bytes_idx = FEATURE_NAMES.index("src_bytes")
        assert features[src_bytes_idx] > 0

    def test_land_detection(self):
        """Test land attack detection (same src/dst)."""
        pkt = {
            "timestamp": datetime.now(timezone.utc),
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.1",
            "src_port": 80,
            "dst_port": 80,
            "protocol": 6,
            "protocol_name": "TCP",
            "packet_size": 100,
            "tcp_flags": 0x02,
        }
        features = self.extractor.extract_features(pkt)
        land_idx = FEATURE_NAMES.index("land")
        assert features[land_idx] == 1.0

    def test_non_land_packet(self, sample_packet_data):
        features = self.extractor.extract_features(sample_packet_data)
        land_idx = FEATURE_NAMES.index("land")
        assert features[land_idx] == 0.0

    def test_hot_indicators_sensitive_port(self):
        pkt = {
            "timestamp": datetime.now(timezone.utc),
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 50000,
            "dst_port": 22,
            "protocol": 6,
            "protocol_name": "TCP",
            "packet_size": 2000,
            "payload_size": 1500,
            "tcp_flags": 0x18,
        }
        features = self.extractor.extract_features(pkt)
        hot_idx = FEATURE_NAMES.index("hot")
        assert features[hot_idx] >= 1.0

    def test_duration_increases(self):
        """Test that duration increases for the same flow."""
        import time
        pkt1 = {
            "timestamp": 1000.0,
            "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 50000, "dst_port": 80,
            "protocol": 6, "protocol_name": "TCP",
            "packet_size": 100, "tcp_flags": 0x02,
        }
        pkt2 = pkt1.copy()
        pkt2["timestamp"] = 1005.0

        self.extractor.extract_features(pkt1)
        features2 = self.extractor.extract_features(pkt2)

        duration_idx = FEATURE_NAMES.index("duration")
        assert features2[duration_idx] == pytest.approx(5.0, abs=0.1)

    def test_extract_features_dict(self, sample_packet_data):
        result = self.extractor.extract_features_dict(sample_packet_data)
        assert isinstance(result, dict)
        assert "duration" in result
        assert "protocol_type" in result
        assert len(result) == NUM_FEATURES

    def test_reset(self, sample_packet_data):
        self.extractor.extract_features(sample_packet_data)
        self.extractor.reset()
        assert len(self.extractor.flow_start_times) == 0
        assert len(self.extractor.tracker.recent_connections) == 0

    def test_udp_protocol(self):
        pkt = {
            "timestamp": datetime.now(timezone.utc),
            "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 50000, "dst_port": 53,
            "protocol": 17, "protocol_name": "UDP",
            "packet_size": 60,
        }
        features = self.extractor.extract_features(pkt)
        protocol_idx = FEATURE_NAMES.index("protocol_type")
        assert features[protocol_idx] == PROTOCOL_TYPE_MAP["udp"]

    def test_icmp_protocol(self):
        pkt = {
            "timestamp": datetime.now(timezone.utc),
            "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 0, "dst_port": 0,
            "protocol": 1, "protocol_name": "ICMP",
            "packet_size": 64,
        }
        features = self.extractor.extract_features(pkt)
        protocol_idx = FEATURE_NAMES.index("protocol_type")
        assert features[protocol_idx] == PROTOCOL_TYPE_MAP["icmp"]


class TestConnectionTracker:
    def setup_method(self):
        self.tracker = ConnectionTracker(window_size=20)

    def test_window_features_empty(self):
        current = {
            "dst_ip": "10.0.0.1",
            "service": "http",
            "src_port": 50000,
            "src_ip": "192.168.1.1",
            "flag": "SF",
        }
        feats = self.tracker.get_window_features(current)
        assert feats["count"] == 0
        assert feats["srv_count"] == 0

    def test_window_count_increments(self):
        conn = {
            "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1",
            "service": "http", "flag": "SF",
            "src_port": 50000, "dst_port": 80,
            "protocol": "tcp",
        }
        for _ in range(5):
            self.tracker.add_connection(conn)

        feats = self.tracker.get_window_features(conn)
        assert feats["count"] == 5

    def test_same_srv_rate(self):
        for i in range(10):
            self.tracker.add_connection({
                "src_ip": "192.168.1.1", "dst_ip": "10.0.0.1",
                "service": "http" if i < 8 else "ftp",
                "flag": "SF", "src_port": 50000 + i,
                "dst_port": 80, "protocol": "tcp",
            })

        feats = self.tracker.get_window_features({
            "dst_ip": "10.0.0.1", "service": "http",
            "src_port": 60000, "src_ip": "192.168.1.1",
            "flag": "SF",
        })
        assert feats["same_srv_rate"] == pytest.approx(0.8, abs=0.01)
