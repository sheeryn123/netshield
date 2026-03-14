"""
Kafka consumer for processing packet data from the streaming pipeline.

Consumes packets, runs them through the ML models, and stores results.
"""

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import structlog

from app.config import settings

logger = structlog.get_logger(__name__)


class KafkaPacketConsumer:
    """
    Async Kafka consumer that reads packet data, runs ML inference,
    and triggers alerts.
    """

    def __init__(
        self,
        bootstrap_servers: Optional[str] = None,
        topic: Optional[str] = None,
        group_id: Optional[str] = None,
        batch_size: int = 64,
    ):
        self.bootstrap_servers = bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS
        self.topic = topic or settings.KAFKA_TOPIC_PACKETS
        self.group_id = group_id or settings.KAFKA_CONSUMER_GROUP
        self.batch_size = batch_size
        self._consumer = None
        self._running = False
        self._handlers: List[Callable] = []
        self._message_count = 0

    def register_handler(self, handler: Callable) -> None:
        """Register a coroutine handler for consumed messages."""
        self._handlers.append(handler)

    async def start(self) -> None:
        """Initialize the Kafka consumer and begin consuming."""
        try:
            from aiokafka import AIOKafkaConsumer

            self._consumer = AIOKafkaConsumer(
                self.topic,
                bootstrap_servers=self.bootstrap_servers,
                group_id=self.group_id,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                auto_offset_reset="latest",
                enable_auto_commit=True,
                auto_commit_interval_ms=5000,
                max_poll_records=self.batch_size,
            )
            await self._consumer.start()
            self._running = True
            logger.info(
                "kafka_consumer_started",
                topic=self.topic,
                group=self.group_id,
            )

            # Start consuming
            asyncio.create_task(self._consume_loop())

        except ImportError:
            logger.warning("aiokafka_not_installed")
        except Exception as e:
            logger.error("kafka_consumer_start_failed", error=str(e))

    async def _consume_loop(self) -> None:
        """Main consume loop."""
        batch: List[Dict[str, Any]] = []

        try:
            async for message in self._consumer:
                if not self._running:
                    break

                packet_data = message.value
                self._message_count += 1
                batch.append(packet_data)

                if len(batch) >= self.batch_size:
                    await self._process_batch(batch)
                    batch = []

        except Exception as e:
            logger.error("kafka_consume_error", error=str(e))
        finally:
            # Process remaining batch
            if batch:
                await self._process_batch(batch)

    async def _process_batch(self, batch: List[Dict[str, Any]]) -> None:
        """Process a batch of consumed messages through all handlers."""
        for handler in self._handlers:
            try:
                await handler(batch)
            except Exception as e:
                logger.error(
                    "handler_error",
                    handler=handler.__name__,
                    error=str(e),
                    batch_size=len(batch),
                )

    async def stop(self) -> None:
        """Stop the consumer."""
        self._running = False
        if self._consumer is not None:
            try:
                await self._consumer.stop()
            except Exception:
                pass
            logger.info(
                "kafka_consumer_stopped",
                total_messages=self._message_count,
            )

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def message_count(self) -> int:
        return self._message_count


class PacketProcessor:
    """
    Pipeline processor invoked by the Kafka consumer.

    Orchestrates feature extraction, ML prediction, alerting,
    and database storage for consumed packets.
    """

    def __init__(self):
        self._classifier = None
        self._autoencoder = None
        self._feature_extractor = None
        self._preprocessor = None

    def set_models(self, classifier, autoencoder, feature_extractor, preprocessor) -> None:
        """Inject ML model dependencies."""
        self._classifier = classifier
        self._autoencoder = autoencoder
        self._feature_extractor = feature_extractor
        self._preprocessor = preprocessor

    async def process_batch(self, packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Process a batch of packets through the full pipeline.

        1. Extract features
        2. Run ensemble classifier
        3. Run anomaly detector
        4. Combine results
        """
        import numpy as np

        if not self._feature_extractor:
            from app.ml.feature_extractor import FeatureExtractor
            self._feature_extractor = FeatureExtractor()

        results = []

        for pkt in packets:
            result = pkt.copy()

            # Extract features
            features = self._feature_extractor.extract_features(pkt)
            result["features"] = {
                name: float(features[i])
                for i, name in enumerate(self._feature_extractor.get_feature_names())
            }

            # Preprocess
            if self._preprocessor and self._preprocessor.is_fitted:
                features_scaled = self._preprocessor.transform(features.reshape(1, -1))
            else:
                features_scaled = features.reshape(1, -1)

            # Classify
            if self._classifier and self._classifier.is_trained:
                label, confidence = self._classifier.predict_single(features_scaled[0])
                result["prediction"] = label
                result["confidence"] = confidence
            else:
                result["prediction"] = "normal"
                result["confidence"] = 0.0

            # Anomaly detection
            if self._autoencoder and self._autoencoder.is_trained:
                anomaly_score, is_anomaly = self._autoencoder.predict_single(features_scaled[0])
                result["anomaly_score"] = anomaly_score
                result["is_anomaly"] = is_anomaly
            else:
                result["anomaly_score"] = 0.0
                result["is_anomaly"] = False

            results.append(result)

        return results
