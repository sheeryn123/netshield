"""Shared test fixtures for NetShield tests."""

import asyncio
import os
from datetime import datetime, timezone
from typing import AsyncGenerator, Dict, Any

import numpy as np
import pytest
import pytest_asyncio

# Force test environment
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-ci")
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://netshield:netshield_secret@localhost:5432/netshield_test")


@pytest.fixture(scope="session")
def event_loop():
    """Create a session-scoped event loop."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def sample_packet_data() -> Dict[str, Any]:
    """Return a sample packet data dictionary."""
    return {
        "timestamp": datetime.now(timezone.utc),
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "src_port": 45321,
        "dst_port": 80,
        "protocol": 6,
        "protocol_name": "TCP",
        "packet_size": 1500,
        "payload_size": 1400,
        "tcp_flags": 0x18,  # PSH+ACK
        "ttl": 64,
    }


@pytest.fixture
def sample_packets() -> list:
    """Return a list of sample packet data dicts."""
    base_time = datetime.now(timezone.utc)
    packets = []
    for i in range(20):
        packets.append({
            "timestamp": base_time,
            "src_ip": f"192.168.1.{100 + i % 5}",
            "dst_ip": f"10.0.0.{1 + i % 3}",
            "src_port": 40000 + i,
            "dst_port": [80, 443, 22, 53, 8080][i % 5],
            "protocol": 6,
            "protocol_name": "TCP",
            "packet_size": 100 + i * 50,
            "payload_size": 50 + i * 30,
            "tcp_flags": 0x18,
            "ttl": 64,
        })
    return packets


@pytest.fixture
def sample_training_data():
    """Generate synthetic training data matching NSL-KDD format."""
    np.random.seed(42)
    n_samples = 500
    n_features = 41

    X = np.random.rand(n_samples, n_features).astype(np.float32)

    # Create imbalanced labels: mostly normal
    y = np.zeros(n_samples, dtype=np.int64)
    y[300:400] = 1  # DoS
    y[400:450] = 2  # Probe
    y[450:480] = 3  # R2L
    y[480:500] = 4  # U2R

    return X, y


@pytest.fixture
def normal_training_data():
    """Generate synthetic normal-only training data for autoencoder."""
    np.random.seed(42)
    n_samples = 300
    n_features = 41
    X = np.random.rand(n_samples, n_features).astype(np.float32) * 0.5 + 0.1
    return X


@pytest.fixture
def sample_alert_data() -> Dict[str, Any]:
    """Return sample alert data."""
    return {
        "alert_id": "test-alert-001",
        "severity": "high",
        "category": "dos",
        "title": "DoS Attack Detected from 192.168.1.100",
        "description": "ML model detected DoS with 95% confidence.",
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "src_port": 45321,
        "dst_port": 80,
        "protocol": "TCP",
        "threat_type": "dos",
        "confidence": 0.95,
        "status": "open",
        "timestamp": datetime.now(timezone.utc),
    }


@pytest.fixture
def multiple_alerts() -> list:
    """Return a list of alert data dicts for report testing."""
    base_time = datetime.now(timezone.utc)
    severities = ["critical", "high", "high", "medium", "medium", "medium", "low", "low", "info", "info"]
    threat_types = ["u2r", "dos", "dos", "probe", "probe", "dos", "probe", "probe", "probe", "probe"]

    alerts = []
    for i in range(10):
        alerts.append({
            "alert_id": f"test-alert-{i:03d}",
            "severity": severities[i],
            "category": threat_types[i],
            "title": f"Alert {i}",
            "description": f"Test alert {i}",
            "src_ip": f"192.168.1.{100 + i}",
            "dst_ip": "10.0.0.1",
            "src_port": 40000 + i,
            "dst_port": [80, 443, 22, 25, 3389][i % 5],
            "protocol": "TCP",
            "threat_type": threat_types[i],
            "confidence": 0.5 + i * 0.05,
            "status": "open",
            "timestamp": base_time,
        })
    return alerts
