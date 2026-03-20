"""
Background tasks for packet capture and processing.
"""

import asyncio
from typing import Any, Dict, List, Optional

import structlog

from app.config import settings
from app.capture.packet_capture import PacketCapture
from app.capture.flow_analyzer import FlowAnalyzer
from app.capture.kafka_producer import KafkaPacketProducer
from app.ml.feature_extractor import FeatureExtractor

logger = structlog.get_logger(__name__)


class CaptureManager:
    """
    Orchestrate packet capture, feature extraction, and Kafka streaming.
    """

    def __init__(self):
        self.capture = PacketCapture(
            interface=settings.CAPTURE_INTERFACE,
            bpf_filter=settings.CAPTURE_BPF_FILTER,
            snap_length=settings.CAPTURE_SNAP_LENGTH,
        )
        self.flow_analyzer = FlowAnalyzer(flow_timeout=120.0)
        self.feature_extractor = FeatureExtractor()
        self.kafka_producer = KafkaPacketProducer()
        self._running = False
        self._packet_buffer: List[Dict[str, Any]] = []
        self._buffer_lock = asyncio.Lock()

    async def start_capture(self) -> None:
        """Start the packet capture pipeline."""
        if self._running:
            logger.warning("capture_already_running")
            return

        # Connect to Kafka
        try:
            await self.kafka_producer.connect()
        except Exception as e:
            logger.warning("kafka_connection_failed", error=str(e))

        # Register packet callback
        self.capture.register_callback(self._on_packet_captured)

        # Start capture in background thread
        self.capture.start()
        self._running = True

        # Start buffer flush task
        asyncio.create_task(self._flush_buffer_loop())

        logger.info("capture_pipeline_started", interface=settings.CAPTURE_INTERFACE)

    async def stop_capture(self) -> None:
        """Stop the capture pipeline."""
        self._running = False
        self.capture.stop()
        await self.kafka_producer.close()
        logger.info("capture_pipeline_stopped")

    def _on_packet_captured(self, packet_data: Dict[str, Any]) -> None:
        """Callback invoked for each captured packet (from capture thread)."""
        # Extract features
        features = self.feature_extractor.extract_features_dict(packet_data)
        packet_data["features"] = features

        # Update flow
        self.flow_analyzer.process_packet(packet_data)

        # Add to buffer for async processing
        self._packet_buffer.append(packet_data)

    async def _flush_buffer_loop(self) -> None:
        """Periodically flush the packet buffer to Kafka and database."""
        while self._running:
            await asyncio.sleep(1.0)

            if not self._packet_buffer:
                continue

            # Swap buffer
            async with self._buffer_lock:
                batch = self._packet_buffer.copy()
                self._packet_buffer.clear()

            # Send to Kafka
            if self.kafka_producer.is_connected and batch:
                sent = await self.kafka_producer.send_batch(batch)
                logger.debug("kafka_batch_sent", count=sent)

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "capture": self.capture.stats,
            "flows": self.flow_analyzer.stats,
            "buffer_size": len(self._packet_buffer),
            "kafka_connected": self.kafka_producer.is_connected,
        }
