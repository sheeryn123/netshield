"""
Scapy-based live packet capture engine.

Captures packets from a network interface, extracts metadata, and
pushes raw packet data into the processing pipeline.
"""

import asyncio
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from collections import deque

import structlog

logger = structlog.get_logger(__name__)

# Protocol number to name mapping
PROTOCOL_NAMES = {
    1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE",
    50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}


class PacketCapture:
    """
    Live packet capture using Scapy.

    Runs a sniffer in a background thread and invokes registered
    callbacks for each captured packet.
    """

    def __init__(
        self,
        interface: str = "eth0",
        bpf_filter: str = "",
        snap_length: int = 65535,
        buffer_size: int = 2097152,
        batch_size: int = 32,
        batch_timeout: float = 1.0,
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.snap_length = snap_length
        self.buffer_size = buffer_size
        self.batch_size = batch_size
        self.batch_timeout = batch_timeout
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        self._packet_count = 0
        self._start_time: Optional[float] = None
        self._buffer: deque = deque(maxlen=10000)

    def register_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Register a function to be called for each processed packet."""
        self._callbacks.append(callback)

    def start(self) -> None:
        """Start capturing packets in a background thread."""
        if self._running:
            logger.warning("capture_already_running")
            return

        self._running = True
        self._start_time = time.time()
        self._packet_count = 0

        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()
        logger.info(
            "capture_started",
            interface=self.interface,
            filter=self.bpf_filter,
        )

    def stop(self) -> None:
        """Stop the packet capture."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)

        elapsed = time.time() - (self._start_time or time.time())
        logger.info(
            "capture_stopped",
            total_packets=self._packet_count,
            duration=round(elapsed, 2),
            pps=round(self._packet_count / max(elapsed, 1), 2),
        )

    def _capture_loop(self) -> None:
        """Main capture loop running in a thread."""
        try:
            from scapy.all import sniff
            sniff(
                iface=self.interface,
                filter=self.bpf_filter if self.bpf_filter else None,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda _: not self._running,
            )
        except ImportError:
            logger.error("scapy_not_installed")
        except PermissionError:
            logger.error("capture_permission_denied, need root/CAP_NET_RAW")
        except Exception as e:
            logger.error("capture_error", error=str(e))
            self._running = False

    def _process_packet(self, packet) -> None:
        """Extract data from a Scapy packet and invoke callbacks."""
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            from scapy.layers.inet6 import IPv6

            packet_data = self._extract_packet_data(packet)
            if packet_data is None:
                return

            self._packet_count += 1
            self._buffer.append(packet_data)

            for callback in self._callbacks:
                try:
                    callback(packet_data)
                except Exception as e:
                    logger.error("callback_error", error=str(e))

        except Exception as e:
            logger.error("packet_processing_error", error=str(e))

    def _extract_packet_data(self, packet) -> Optional[Dict[str, Any]]:
        """Extract structured data from a raw Scapy packet."""
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6

        data: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc),
            "packet_size": len(packet),
            "payload_size": 0,
        }

        # IP layer
        if IP in packet:
            ip = packet[IP]
            data["src_ip"] = ip.src
            data["dst_ip"] = ip.dst
            data["protocol"] = ip.proto
            data["protocol_name"] = PROTOCOL_NAMES.get(ip.proto, "OTHER")
            data["ttl"] = ip.ttl
            data["ip_flags"] = int(ip.flags)
            data["ip_frag"] = ip.frag
            data["wrong_fragment"] = 1 if ip.frag > 0 and ip.flags == 1 else 0
        elif IPv6 in packet:
            ipv6 = packet[IPv6]
            data["src_ip"] = ipv6.src
            data["dst_ip"] = ipv6.dst
            data["protocol"] = ipv6.nh
            data["protocol_name"] = PROTOCOL_NAMES.get(ipv6.nh, "OTHER")
            data["ttl"] = ipv6.hlim
        else:
            return None  # Skip non-IP packets

        # TCP layer
        if TCP in packet:
            tcp = packet[TCP]
            data["src_port"] = tcp.sport
            data["dst_port"] = tcp.dport
            data["tcp_flags"] = int(tcp.flags)
            data["urgent"] = 1 if tcp.flags.U else 0
            data["protocol_name"] = "TCP"
            if tcp.payload:
                data["payload_size"] = len(tcp.payload)

        # UDP layer
        elif UDP in packet:
            udp = packet[UDP]
            data["src_port"] = udp.sport
            data["dst_port"] = udp.dport
            data["protocol_name"] = "UDP"
            if udp.payload:
                data["payload_size"] = len(udp.payload)

        # ICMP layer
        elif ICMP in packet:
            icmp = packet[ICMP]
            data["src_port"] = 0
            data["dst_port"] = 0
            data["protocol_name"] = "ICMP"
            data["icmp_type"] = icmp.type
            data["icmp_code"] = icmp.code

        else:
            data["src_port"] = 0
            data["dst_port"] = 0

        return data

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def packet_count(self) -> int:
        return self._packet_count

    @property
    def stats(self) -> Dict[str, Any]:
        elapsed = time.time() - (self._start_time or time.time())
        return {
            "running": self._running,
            "interface": self.interface,
            "total_packets": self._packet_count,
            "duration_seconds": round(elapsed, 2),
            "packets_per_second": round(self._packet_count / max(elapsed, 1), 2),
            "buffer_size": len(self._buffer),
        }

    def get_recent_packets(self, count: int = 100) -> List[Dict[str, Any]]:
        """Return the most recent packets from the buffer."""
        return list(self._buffer)[-count:]
