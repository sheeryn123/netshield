"""
PCAP file reader for batch analysis.

Reads packets from PCAP/PCAPNG files and extracts the same structured
data as the live capture engine.
"""

import os
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional

import structlog

logger = structlog.get_logger(__name__)

PROTOCOL_NAMES = {
    1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE",
    50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}


class PcapReader:
    """Read and parse PCAP files into structured packet data."""

    def __init__(self):
        self._scapy_available = False
        self._dpkt_available = False

        try:
            from scapy.all import rdpcap
            self._scapy_available = True
        except ImportError:
            pass

        try:
            import dpkt
            self._dpkt_available = True
        except ImportError:
            pass

    def read_pcap(self, filepath: str, max_packets: int = 0) -> List[Dict[str, Any]]:
        """
        Read all packets from a PCAP file.

        Parameters
        ----------
        filepath : str
            Path to the PCAP/PCAPNG file.
        max_packets : int
            Maximum packets to read (0 = unlimited).

        Returns
        -------
        list of dicts with packet data
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"PCAP file not found: {filepath}")

        file_size = os.path.getsize(filepath)
        logger.info("reading_pcap", path=filepath, size_bytes=file_size)

        if self._scapy_available:
            return self._read_with_scapy(filepath, max_packets)
        elif self._dpkt_available:
            return self._read_with_dpkt(filepath, max_packets)
        else:
            raise RuntimeError("Neither scapy nor dpkt is available for PCAP reading")

    def _read_with_scapy(self, filepath: str, max_packets: int) -> List[Dict[str, Any]]:
        """Read PCAP using Scapy."""
        from scapy.all import rdpcap
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6

        packets = rdpcap(filepath, count=max_packets if max_packets > 0 else -1)
        results = []

        for pkt in packets:
            data: Dict[str, Any] = {
                "timestamp": float(pkt.time),
                "packet_size": len(pkt),
                "payload_size": 0,
            }

            if IP in pkt:
                ip = pkt[IP]
                data["src_ip"] = ip.src
                data["dst_ip"] = ip.dst
                data["protocol"] = ip.proto
                data["protocol_name"] = PROTOCOL_NAMES.get(ip.proto, "OTHER")
                data["ttl"] = ip.ttl
                data["wrong_fragment"] = 1 if ip.frag > 0 else 0
            elif IPv6 in pkt:
                ipv6 = pkt[IPv6]
                data["src_ip"] = ipv6.src
                data["dst_ip"] = ipv6.dst
                data["protocol"] = ipv6.nh
                data["protocol_name"] = PROTOCOL_NAMES.get(ipv6.nh, "OTHER")
                data["ttl"] = ipv6.hlim
            else:
                continue  # Skip non-IP

            if TCP in pkt:
                tcp = pkt[TCP]
                data["src_port"] = tcp.sport
                data["dst_port"] = tcp.dport
                data["tcp_flags"] = int(tcp.flags)
                data["urgent"] = 1 if tcp.flags.U else 0
                data["protocol_name"] = "TCP"
                if tcp.payload:
                    data["payload_size"] = len(tcp.payload)
            elif UDP in pkt:
                udp = pkt[UDP]
                data["src_port"] = udp.sport
                data["dst_port"] = udp.dport
                data["protocol_name"] = "UDP"
                if udp.payload:
                    data["payload_size"] = len(udp.payload)
            elif ICMP in pkt:
                data["src_port"] = 0
                data["dst_port"] = 0
                data["protocol_name"] = "ICMP"
            else:
                data["src_port"] = 0
                data["dst_port"] = 0

            results.append(data)

        logger.info("pcap_read_complete", packets=len(results))
        return results

    def _read_with_dpkt(self, filepath: str, max_packets: int) -> List[Dict[str, Any]]:
        """Read PCAP using dpkt (lighter weight alternative)."""
        import dpkt
        import socket

        results = []
        count = 0

        with open(filepath, "rb") as f:
            try:
                pcap = dpkt.pcap.Reader(f)
            except ValueError:
                f.seek(0)
                pcap = dpkt.pcapng.Reader(f)

            for ts, buf in pcap:
                if max_packets > 0 and count >= max_packets:
                    break

                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                except Exception:
                    continue

                if not isinstance(eth.data, dpkt.ip.IP):
                    continue

                ip = eth.data
                data: Dict[str, Any] = {
                    "timestamp": float(ts),
                    "packet_size": len(buf),
                    "payload_size": 0,
                    "src_ip": socket.inet_ntoa(ip.src),
                    "dst_ip": socket.inet_ntoa(ip.dst),
                    "protocol": ip.p,
                    "protocol_name": PROTOCOL_NAMES.get(ip.p, "OTHER"),
                    "ttl": ip.ttl,
                    "wrong_fragment": 1 if ip.off & dpkt.ip.IP_MF else 0,
                }

                if isinstance(ip.data, dpkt.tcp.TCP):
                    tcp = ip.data
                    data["src_port"] = tcp.sport
                    data["dst_port"] = tcp.dport
                    data["tcp_flags"] = tcp.flags
                    data["urgent"] = 1 if tcp.flags & dpkt.tcp.TH_URG else 0
                    data["protocol_name"] = "TCP"
                    data["payload_size"] = len(tcp.data)
                elif isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    data["src_port"] = udp.sport
                    data["dst_port"] = udp.dport
                    data["protocol_name"] = "UDP"
                    data["payload_size"] = len(udp.data)
                elif isinstance(ip.data, dpkt.icmp.ICMP):
                    data["src_port"] = 0
                    data["dst_port"] = 0
                    data["protocol_name"] = "ICMP"
                else:
                    data["src_port"] = 0
                    data["dst_port"] = 0

                results.append(data)
                count += 1

        logger.info("pcap_dpkt_read_complete", packets=len(results))
        return results

    def iterate_pcap(
        self, filepath: str, chunk_size: int = 1000
    ) -> Generator[List[Dict[str, Any]], None, None]:
        """
        Iterate over a PCAP file in chunks for memory-efficient processing.

        Yields
        ------
        list of dicts, each chunk containing up to chunk_size packets
        """
        all_packets = self.read_pcap(filepath)
        for i in range(0, len(all_packets), chunk_size):
            yield all_packets[i : i + chunk_size]

    def get_pcap_info(self, filepath: str) -> Dict[str, Any]:
        """Return metadata about a PCAP file without reading all packets."""
        file_size = os.path.getsize(filepath)
        packets = self.read_pcap(filepath, max_packets=10)
        first_ts = packets[0]["timestamp"] if packets else 0
        last_ts = packets[-1]["timestamp"] if packets else 0

        return {
            "file_size_bytes": file_size,
            "file_size_mb": round(file_size / (1024 * 1024), 2),
            "sample_packets": len(packets),
            "first_timestamp": first_ts,
            "last_timestamp": last_ts,
        }
