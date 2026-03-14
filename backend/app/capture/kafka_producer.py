"""
Kafka producer for streaming packet data to the processing pipeline.
"""

import json
import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import structlog

from app.config import settings

logger = structlog.get_logger(__name__)


class KafkaPacketProducer:
    """Async Kafka producer that publishes captured packet data."""

    def __init__(
        self,
        bootstrap_servers: Optional[str] = None,
        topic: Optional[str] = None,
    ):
        self.bootstrap_servers = bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS
        self.topic = topic or settings.KAFKA_TOPIC_PACKETS
        self._producer = None
        self._connected = False

    async def connect(self) -> None:
        """Initialize the Kafka producer connection."""
        try:
            from aiokafka import AIOKafkaProducer

            self._producer = AIOKafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
                compression_type="gzip",
                linger_ms=50,
                batch_size=32768,
                max_request_size=1048576,
            )
            await self._producer.start()
            self._connected = True
            logger.info(
                "kafka_producer_connected",
                servers=self.bootstrap_servers,
                topic=self.topic,
            )
        except ImportError:
            logger.warning("aiokafka_not_installed")
        except Exception as e:
            logger.error("kafka_producer_connection_failed", error=str(e))

    async def send_packet(self, packet_data: Dict[str, Any]) -> bool:
        """
        Publish a single packet to the Kafka topic.

        Returns True if the message was sent successfully.
        """
        if not self._connected or self._producer is None:
            return False

        try:
            # Serialize timestamps
            data = packet_data.copy()
            if isinstance(data.get("timestamp"), datetime):
                data["timestamp"] = data["timestamp"].isoformat()

            key = f"{data.get('src_ip', '')}:{data.get('dst_ip', '')}".encode("utf-8")

            await self._producer.send_and_wait(
                self.topic, value=data, key=key,
            )
            return True
        except Exception as e:
            logger.error("kafka_send_failed", error=str(e))
            return False

    async def send_batch(self, packets: list) -> int:
        """
        Publish a batch of packets. Returns the number successfully sent.
        """
        if not self._connected or self._producer is None:
            return 0

        sent = 0
        for pkt in packets:
            data = pkt.copy()
            if isinstance(data.get("timestamp"), datetime):
                data["timestamp"] = data["timestamp"].isoformat()

            key = f"{data.get('src_ip', '')}:{data.get('dst_ip', '')}".encode("utf-8")

            try:
                await self._producer.send(self.topic, value=data, key=key)
                sent += 1
            except Exception as e:
                logger.error("kafka_batch_send_error", error=str(e))

        # Flush the batch
        try:
            await self._producer.flush()
        except Exception:
            pass

        return sent

    async def send_alert(self, alert_data: Dict[str, Any]) -> bool:
        """Publish an alert to the alerts topic."""
        if not self._connected or self._producer is None:
            return False

        try:
            data = alert_data.copy()
            for key in ("timestamp", "created_at", "first_seen", "last_seen"):
                if isinstance(data.get(key), datetime):
                    data[key] = data[key].isoformat()

            await self._producer.send_and_wait(
                settings.KAFKA_TOPIC_ALERTS, value=data,
            )
            return True
        except Exception as e:
            logger.error("kafka_alert_send_failed", error=str(e))
            return False

    async def close(self) -> None:
        """Shut down the producer."""
        if self._producer is not None:
            try:
                await self._producer.stop()
            except Exception:
                pass
            self._connected = False
            logger.info("kafka_producer_closed")

    @property
    def is_connected(self) -> bool:
        return self._connected
