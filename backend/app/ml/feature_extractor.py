"""
Network packet feature extraction for ML models.

Extracts 41 features aligned with the NSL-KDD dataset format plus additional
flow-level statistics. This is the core signal source for the ensemble
classifier and the anomaly autoencoder.
"""

import math
import struct
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# NSL-KDD protocol type mapping
PROTOCOL_TYPE_MAP = {"tcp": 0, "udp": 1, "icmp": 2}

# NSL-KDD service mapping (most common services)
SERVICE_MAP = {
    "http": 0, "smtp": 1, "ftp": 2, "ftp_data": 3, "ssh": 4, "dns": 5,
    "telnet": 6, "https": 7, "pop3": 8, "imap": 9, "ntp": 10, "snmp": 11,
    "ldap": 12, "mysql": 13, "netbios": 14, "dhcp": 15, "other": 16,
}

# TCP flag mapping
TCP_FLAG_MAP = {
    "SF": 0, "S0": 1, "REJ": 2, "RSTR": 3, "RSTO": 4, "SH": 5,
    "S1": 6, "S2": 7, "RSTOS0": 8, "S3": 9, "OTH": 10,
}

PORT_SERVICE_MAP = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3",
    123: "ntp", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "netbios", 993: "imap", 995: "pop3", 3306: "mysql",
    3389: "other", 5432: "other", 8080: "http", 8443: "https",
}

# Feature names in the order expected by the model
FEATURE_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

NUM_FEATURES = len(FEATURE_NAMES)


class ConnectionTracker:
    """
    Track connection statistics for time-window and host-based features.
    Maintains a sliding window of recent connections to compute rates.
    """

    def __init__(self, window_size: int = 100):
        self.window_size = window_size
        self.recent_connections: List[Dict[str, Any]] = []
        self.dst_host_history: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    def add_connection(self, conn: Dict[str, Any]) -> None:
        """Record a connection for window-based feature computation."""
        self.recent_connections.append(conn)
        if len(self.recent_connections) > self.window_size * 2:
            self.recent_connections = self.recent_connections[-self.window_size:]

        dst = conn.get("dst_ip", "")
        self.dst_host_history[dst].append(conn)
        if len(self.dst_host_history[dst]) > self.window_size:
            self.dst_host_history[dst] = self.dst_host_history[dst][-self.window_size:]

    def get_window_features(self, current: Dict[str, Any]) -> Dict[str, float]:
        """Compute time-window based features (count, srv_count, error rates)."""
        window = self.recent_connections[-self.window_size:]
        dst_ip = current.get("dst_ip", "")
        service = current.get("service", "other")

        same_dst = [c for c in window if c.get("dst_ip") == dst_ip]
        same_srv = [c for c in same_dst if c.get("service") == service]

        count = len(same_dst)
        srv_count = len(same_srv)

        # Error rates
        syn_errors = sum(1 for c in same_dst if c.get("flag", "") in ("S0", "S1", "S2", "S3"))
        rej_errors = sum(1 for c in same_dst if c.get("flag", "") == "REJ")

        serror_rate = syn_errors / max(count, 1)
        rerror_rate = rej_errors / max(count, 1)

        srv_syn_errors = sum(1 for c in same_srv if c.get("flag", "") in ("S0", "S1", "S2", "S3"))
        srv_rej_errors = sum(1 for c in same_srv if c.get("flag", "") == "REJ")

        srv_serror_rate = srv_syn_errors / max(srv_count, 1)
        srv_rerror_rate = srv_rej_errors / max(srv_count, 1)

        # Service diversity
        unique_services = len(set(c.get("service", "other") for c in same_dst))
        same_srv_rate = srv_count / max(count, 1)
        diff_srv_rate = 1.0 - same_srv_rate

        unique_hosts = len(set(c.get("dst_ip", "") for c in [
            c for c in window if c.get("service") == service
        ]))
        srv_diff_host_rate = unique_hosts / max(srv_count, 1)

        return {
            "count": float(count),
            "srv_count": float(srv_count),
            "serror_rate": serror_rate,
            "srv_serror_rate": srv_serror_rate,
            "rerror_rate": rerror_rate,
            "srv_rerror_rate": srv_rerror_rate,
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": diff_srv_rate,
            "srv_diff_host_rate": min(srv_diff_host_rate, 1.0),
        }

    def get_dst_host_features(self, current: Dict[str, Any]) -> Dict[str, float]:
        """Compute destination-host based features."""
        dst_ip = current.get("dst_ip", "")
        service = current.get("service", "other")
        src_port = current.get("src_port", 0)

        history = self.dst_host_history.get(dst_ip, [])[-self.window_size:]
        dst_count = len(history)

        same_srv = [c for c in history if c.get("service") == service]
        dst_srv_count = len(same_srv)

        dst_same_srv_rate = dst_srv_count / max(dst_count, 1)
        dst_diff_srv_rate = 1.0 - dst_same_srv_rate

        same_src_port = sum(1 for c in history if c.get("src_port") == src_port)
        dst_same_src_port_rate = same_src_port / max(dst_count, 1)

        unique_hosts_in_srv = len(set(
            c.get("src_ip", "") for c in same_srv
        ))
        srv_diff_host_rate = unique_hosts_in_srv / max(dst_srv_count, 1)

        # Error rates for dst host
        syn_errors = sum(1 for c in history if c.get("flag", "") in ("S0", "S1", "S2", "S3"))
        rej_errors = sum(1 for c in history if c.get("flag", "") == "REJ")
        dst_serror_rate = syn_errors / max(dst_count, 1)
        dst_rerror_rate = rej_errors / max(dst_count, 1)

        srv_syn_errors = sum(1 for c in same_srv if c.get("flag", "") in ("S0", "S1", "S2", "S3"))
        srv_rej_errors = sum(1 for c in same_srv if c.get("flag", "") == "REJ")
        dst_srv_serror_rate = srv_syn_errors / max(dst_srv_count, 1)
        dst_srv_rerror_rate = srv_rej_errors / max(dst_srv_count, 1)

        return {
            "dst_host_count": float(min(dst_count, 255)),
            "dst_host_srv_count": float(min(dst_srv_count, 255)),
            "dst_host_same_srv_rate": dst_same_srv_rate,
            "dst_host_diff_srv_rate": dst_diff_srv_rate,
            "dst_host_same_src_port_rate": dst_same_src_port_rate,
            "dst_host_srv_diff_host_rate": min(srv_diff_host_rate, 1.0),
            "dst_host_serror_rate": dst_serror_rate,
            "dst_host_srv_serror_rate": dst_srv_serror_rate,
            "dst_host_rerror_rate": dst_rerror_rate,
            "dst_host_srv_rerror_rate": dst_srv_rerror_rate,
        }


class FeatureExtractor:
    """
    Extract 41 NSL-KDD-style features from raw packet data.

    Call `extract_features()` for single packets or `extract_batch()`
    for bulk processing. The returned feature vector has the same
    dimensionality and semantics as the NSL-KDD dataset.
    """

    def __init__(self, window_size: int = 100):
        self.tracker = ConnectionTracker(window_size=window_size)
        self.flow_start_times: Dict[str, float] = {}

    def extract_features(self, packet_data: Dict[str, Any]) -> np.ndarray:
        """
        Extract the 41-feature vector from a single packet/connection record.

        Parameters
        ----------
        packet_data : dict
            Raw packet information containing keys like src_ip, dst_ip,
            src_port, dst_port, protocol, packet_size, tcp_flags, ttl, etc.

        Returns
        -------
        np.ndarray
            Feature vector of shape (41,).
        """
        features = self._extract_basic_features(packet_data)
        conn_record = self._build_connection_record(packet_data, features)

        # Window features
        window_feats = self.tracker.get_window_features(conn_record)
        features.update(window_feats)

        # Dst host features
        dst_feats = self.tracker.get_dst_host_features(conn_record)
        features.update(dst_feats)

        # Register connection
        self.tracker.add_connection(conn_record)

        # Build vector in canonical order
        vector = np.array(
            [features.get(name, 0.0) for name in FEATURE_NAMES],
            dtype=np.float32,
        )
        return vector

    def extract_batch(self, packets: List[Dict[str, Any]]) -> np.ndarray:
        """
        Extract features from a list of packets.

        Returns
        -------
        np.ndarray
            Feature matrix of shape (N, 41).
        """
        vectors = [self.extract_features(pkt) for pkt in packets]
        if not vectors:
            return np.empty((0, NUM_FEATURES), dtype=np.float32)
        return np.stack(vectors)

    def extract_features_dict(self, packet_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract features and return as a named dictionary."""
        vector = self.extract_features(packet_data)
        return {name: float(vector[i]) for i, name in enumerate(FEATURE_NAMES)}

    def _extract_basic_features(self, pkt: Dict[str, Any]) -> Dict[str, float]:
        """Extract basic per-connection features (features 1-9 in NSL-KDD)."""
        protocol_name = pkt.get("protocol_name", "tcp").lower()
        protocol_type = PROTOCOL_TYPE_MAP.get(protocol_name, 0)

        # Determine service from dst_port
        dst_port = pkt.get("dst_port", 0) or 0
        service_name = PORT_SERVICE_MAP.get(dst_port, "other")
        service_code = SERVICE_MAP.get(service_name, SERVICE_MAP["other"])

        # Duration
        flow_key = self._flow_key(pkt)
        now = pkt.get("timestamp")
        if isinstance(now, datetime):
            now_ts = now.timestamp()
        elif isinstance(now, (int, float)):
            now_ts = float(now)
        else:
            now_ts = datetime.now(timezone.utc).timestamp()

        if flow_key not in self.flow_start_times:
            self.flow_start_times[flow_key] = now_ts
        duration = now_ts - self.flow_start_times[flow_key]

        # Flag determination from TCP flags
        flag_str = self._determine_tcp_flag(pkt)
        flag_code = TCP_FLAG_MAP.get(flag_str, TCP_FLAG_MAP.get("OTH", 10))

        src_bytes = pkt.get("payload_size", 0) or pkt.get("packet_size", 0)
        dst_bytes = pkt.get("response_bytes", 0)

        # land: 1 if src and dst are the same host+port
        land = 1.0 if (
            pkt.get("src_ip") == pkt.get("dst_ip")
            and pkt.get("src_port") == pkt.get("dst_port")
            and pkt.get("src_port") is not None
        ) else 0.0

        # Fragment analysis
        wrong_fragment = float(pkt.get("wrong_fragment", 0))
        urgent = float(pkt.get("urgent", 0))

        # Content features (intrinsic to connection)
        hot = self._compute_hot_indicators(pkt)

        return {
            "duration": float(duration),
            "protocol_type": float(protocol_type),
            "service": float(service_code),
            "flag": float(flag_code),
            "src_bytes": float(src_bytes),
            "dst_bytes": float(dst_bytes),
            "land": land,
            "wrong_fragment": wrong_fragment,
            "urgent": urgent,
            "hot": float(hot),
            "num_failed_logins": 0.0,
            "logged_in": 0.0,
            "num_compromised": 0.0,
            "root_shell": 0.0,
            "su_attempted": 0.0,
            "num_root": 0.0,
            "num_file_creations": 0.0,
            "num_shells": 0.0,
            "num_access_files": 0.0,
            "num_outbound_cmds": 0.0,
            "is_host_login": 0.0,
            "is_guest_login": 0.0,
            "_service_name": service_name,
            "_flag_str": flag_str,
        }

    def _determine_tcp_flag(self, pkt: Dict[str, Any]) -> str:
        """Determine the NSL-KDD-style flag from TCP flags."""
        tcp_flags = pkt.get("tcp_flags")
        if tcp_flags is None:
            protocol = pkt.get("protocol_name", "").lower()
            if protocol in ("udp", "icmp"):
                return "SF"
            return "OTH"

        if isinstance(tcp_flags, int):
            syn = bool(tcp_flags & 0x02)
            ack = bool(tcp_flags & 0x10)
            fin = bool(tcp_flags & 0x01)
            rst = bool(tcp_flags & 0x04)
            psh = bool(tcp_flags & 0x08)

            if syn and ack and fin:
                return "SF"  # Normal completed connection
            if syn and not ack and not rst:
                return "S0"  # SYN only (connection attempt, no response)
            if rst and syn:
                return "RSTOS0"
            if rst and not syn and ack:
                return "RSTR"
            if rst and not syn and not ack:
                return "RSTO"
            if syn and ack and not fin:
                return "S1"  # SYN-ACK but no FIN
            if fin and ack:
                return "SF"
            if syn:
                return "S0"
            return "OTH"

        return "OTH"

    def _compute_hot_indicators(self, pkt: Dict[str, Any]) -> int:
        """Compute hot indicators based on port and payload heuristics."""
        hot = 0
        dst_port = pkt.get("dst_port", 0) or 0

        # Sensitive ports
        sensitive_ports = {21, 22, 23, 25, 110, 143, 445, 3306, 3389, 5432}
        if dst_port in sensitive_ports:
            hot += 1

        # Large payload to sensitive port
        payload = pkt.get("payload_size", 0) or 0
        if dst_port in sensitive_ports and payload > 1000:
            hot += 1

        # Non-standard high port
        if dst_port > 49152:
            hot += 1

        return hot

    def _flow_key(self, pkt: Dict[str, Any]) -> str:
        """Build a flow key from the 5-tuple."""
        parts = sorted([
            (pkt.get("src_ip", ""), pkt.get("src_port", 0) or 0),
            (pkt.get("dst_ip", ""), pkt.get("dst_port", 0) or 0),
        ])
        proto = pkt.get("protocol", 0)
        return f"{parts[0][0]}:{parts[0][1]}-{parts[1][0]}:{parts[1][1]}-{proto}"

    def _build_connection_record(
        self, pkt: Dict[str, Any], features: Dict[str, float]
    ) -> Dict[str, Any]:
        """Build a connection record for the window tracker."""
        return {
            "src_ip": pkt.get("src_ip", ""),
            "dst_ip": pkt.get("dst_ip", ""),
            "src_port": pkt.get("src_port", 0),
            "dst_port": pkt.get("dst_port", 0),
            "protocol": pkt.get("protocol_name", "tcp").lower(),
            "service": features.get("_service_name", "other"),
            "flag": features.get("_flag_str", "OTH"),
            "timestamp": pkt.get("timestamp"),
        }

    def reset(self) -> None:
        """Reset all tracking state."""
        self.tracker = ConnectionTracker(window_size=self.tracker.window_size)
        self.flow_start_times.clear()

    @staticmethod
    def get_feature_names() -> List[str]:
        """Return the ordered list of feature names."""
        return list(FEATURE_NAMES)

    @staticmethod
    def get_num_features() -> int:
        """Return the number of features."""
        return NUM_FEATURES
