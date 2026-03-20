"""
Background tasks for ML analysis and alert generation.
"""

import asyncio
from typing import Any, Dict, List, Optional

import numpy as np
import structlog

from app.config import settings
from app.ml.feature_extractor import FeatureExtractor
from app.ml.ensemble_classifier import EnsembleClassifier
from app.ml.autoencoder import AnomalyAutoencoder
from app.ml.preprocessor import Preprocessor
from app.alerting.severity_classifier import SeverityClassifier
from app.alerting.notifier import AlertNotifier
from app.alerting.siem_exporter import SIEMExporter

logger = structlog.get_logger(__name__)


class AnalysisPipeline:
    """
    Real-time ML analysis pipeline.

    Processes batches of packets through feature extraction, ensemble
    classification, anomaly detection, and alert generation.
    """

    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        self.classifier: Optional[EnsembleClassifier] = None
        self.autoencoder: Optional[AnomalyAutoencoder] = None
        self.preprocessor: Optional[Preprocessor] = None
        self.severity_classifier = SeverityClassifier()
        self.notifier = AlertNotifier()
        self.siem_exporter = SIEMExporter()
        self._predictions_count = 0
        self._anomalies_count = 0
        self._threats_count = 0

    def load_models(self) -> bool:
        """Load ML models from disk."""
        self.classifier = EnsembleClassifier()
        self.autoencoder = AnomalyAutoencoder()
        self.preprocessor = Preprocessor()

        classifier_ok = self.classifier.load(settings.MODEL_ENSEMBLE_PATH)
        autoencoder_ok = self.autoencoder.load(settings.MODEL_AUTOENCODER_PATH)

        preprocessor_path = settings.MODEL_DIR + "/preprocessor.pkl"
        preprocessor_ok = self.preprocessor.load(preprocessor_path)

        if not preprocessor_ok:
            self.preprocessor = None

        logger.info(
            "models_loaded",
            classifier=classifier_ok,
            autoencoder=autoencoder_ok,
            preprocessor=preprocessor_ok,
        )
        return classifier_ok

    async def analyze_batch(
        self, packets: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Run a batch of packets through the full analysis pipeline.

        Steps:
        1. Extract features for each packet
        2. Preprocess features
        3. Run ensemble classifier
        4. Run anomaly detector
        5. Generate alerts for threats
        """
        if not packets:
            return []

        results = []

        # Extract features
        feature_vectors = self.feature_extractor.extract_batch(packets)

        # Preprocess
        if self.preprocessor and self.preprocessor.is_fitted:
            feature_vectors_scaled = self.preprocessor.transform(feature_vectors)
        else:
            feature_vectors_scaled = feature_vectors

        # Classify
        predictions = []
        if self.classifier and self.classifier.is_trained:
            pred_results = self.classifier.predict_batch(feature_vectors_scaled)
            predictions = pred_results
        else:
            predictions = [("normal", 0.0)] * len(packets)

        # Anomaly detection
        anomaly_results = []
        if self.autoencoder and self.autoencoder.is_trained:
            scores, flags = self.autoencoder.predict(feature_vectors_scaled)
            anomaly_results = list(zip(scores, flags))
        else:
            anomaly_results = [(0.0, False)] * len(packets)

        # Combine results
        for i, pkt in enumerate(packets):
            label, confidence = predictions[i]
            anomaly_score, is_anomaly = anomaly_results[i]

            result = pkt.copy()
            result["prediction"] = label
            result["confidence"] = float(confidence)
            result["anomaly_score"] = float(anomaly_score)
            result["is_anomaly"] = bool(is_anomaly)

            self._predictions_count += 1
            if label != "normal":
                self._threats_count += 1
            if is_anomaly:
                self._anomalies_count += 1

            results.append(result)

        # Generate alerts for threats
        threat_results = [r for r in results if r["prediction"] != "normal" or r["is_anomaly"]]
        if threat_results:
            await self._generate_alerts(threat_results)

        return results

    async def _generate_alerts(self, threats: List[Dict[str, Any]]) -> None:
        """Generate and dispatch alerts for detected threats."""
        for threat in threats:
            severity = self.severity_classifier.classify(
                threat_type=threat["prediction"],
                confidence=threat["confidence"],
                packet_data=threat,
            )

            alert_data = {
                "severity": severity,
                "category": threat["prediction"],
                "title": f"{threat['prediction'].upper()} detected from {threat.get('src_ip', 'unknown')}",
                "description": (
                    f"ML model detected {threat['prediction']} with "
                    f"{threat['confidence']:.1%} confidence. "
                    f"Anomaly score: {threat['anomaly_score']:.3f}"
                ),
                "src_ip": threat.get("src_ip"),
                "dst_ip": threat.get("dst_ip"),
                "src_port": threat.get("src_port"),
                "dst_port": threat.get("dst_port"),
                "protocol": threat.get("protocol_name"),
                "threat_type": threat["prediction"],
                "confidence": threat["confidence"],
            }

            # Send notifications
            await self.notifier.notify(alert_data)

            # Export to SIEM
            if self.siem_exporter.is_connected:
                self.siem_exporter.export_alert(alert_data)

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "total_predictions": self._predictions_count,
            "total_threats": self._threats_count,
            "total_anomalies": self._anomalies_count,
            "classifier_loaded": (
                self.classifier is not None and self.classifier.is_trained
            ),
            "autoencoder_loaded": (
                self.autoencoder is not None and self.autoencoder.is_trained
            ),
        }
