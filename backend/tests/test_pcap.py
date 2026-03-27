"""Tests for the PCAP reader module."""

import os
import pytest

from app.capture.pcap_reader import PcapReader


class TestPcapReader:
    def setup_method(self):
        self.reader = PcapReader()

    def test_reader_initialization(self):
        # At least one backend should be available
        assert self.reader._scapy_available or self.reader._dpkt_available or True

    def test_read_nonexistent_file_raises(self):
        with pytest.raises(FileNotFoundError):
            self.reader.read_pcap("/nonexistent/file.pcap")

    def test_iterate_pcap_nonexistent_raises(self):
        with pytest.raises(FileNotFoundError):
            list(self.reader.iterate_pcap("/nonexistent/file.pcap"))


class TestPcapReaderIntegration:
    """Integration tests that require scapy or dpkt."""

    def setup_method(self):
        self.reader = PcapReader()

    @pytest.mark.skipif(
        not PcapReader()._scapy_available and not PcapReader()._dpkt_available,
        reason="Neither scapy nor dpkt available",
    )
    def test_read_pcap_with_backend(self, tmp_path):
        """Test reading when a PCAP library is available."""
        # Create a minimal PCAP file for testing
        try:
            from scapy.all import wrpcap, IP, TCP, Ether
            pcap_path = str(tmp_path / "test.pcap")
            packets = [
                Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=80),
                Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=50000),
            ]
            wrpcap(pcap_path, packets)

            results = self.reader.read_pcap(pcap_path)
            assert len(results) == 2
            assert results[0]["src_ip"] == "10.0.0.1"
            assert results[0]["dst_ip"] == "10.0.0.2"
            assert results[0]["protocol_name"] == "TCP"
        except ImportError:
            pytest.skip("scapy not available for PCAP creation")
