"""
Ensemble classifier combining XGBoost and Random Forest.

The two models vote with soft probabilities; the final prediction is
the weighted average. XGBoost receives higher weight (0.6 vs 0.4)
because it typically performs better on the NSL-KDD dataset.
"""

import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
import structlog

logger = structlog.get_logger(__name__)

NUM_CLASSES = 5
CLASS_NAMES = ["normal", "dos", "probe", "r2l", "u2r"]


class EnsembleClassifier:
    """
    XGBoost + Random Forest soft-voting ensemble for network threat
    classification. Supports training, prediction, incremental updates,
    and model persistence.
    """

    def __init__(
        self,
        xgb_weight: float = 0.6,
        rf_weight: float = 0.4,
        xgb_params: Optional[Dict[str, Any]] = None,
        rf_params: Optional[Dict[str, Any]] = None,
    ):
        self.xgb_weight = xgb_weight
        self.rf_weight = rf_weight
        self.xgb_model = None
        self.rf_model = None
        self._is_trained = False
        self.version = "1.0.0"
        self._metrics: Dict[str, float] = {}

        self.xgb_params = xgb_params or {
            "n_estimators": 200,
            "max_depth": 8,
            "learning_rate": 0.1,
            "min_child_weight": 3,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "objective": "multi:softprob",
            "num_class": NUM_CLASSES,
            "eval_metric": "mlogloss",
            "tree_method": "hist",
            "n_jobs": -1,
            "random_state": 42,
            "use_label_encoder": False,
        }

        self.rf_params = rf_params or {
            "n_estimators": 200,
            "max_depth": 20,
            "min_samples_split": 5,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
            "n_jobs": -1,
            "random_state": 42,
            "class_weight": "balanced",
        }

    def train(self, X: np.ndarray, y: np.ndarray) -> Dict[str, Any]:
        """
        Train both XGBoost and Random Forest on the provided data.

        Parameters
        ----------
        X : np.ndarray of shape (n_samples, n_features)
        y : np.ndarray of shape (n_samples,) with integer labels 0-4

        Returns
        -------
        dict with training metrics
        """
        logger.info("ensemble_training_start", samples=X.shape[0], features=X.shape[1])
        start_time = time.time()

        # Train XGBoost
        try:
            import xgboost as xgb

            self.xgb_model = xgb.XGBClassifier(**self.xgb_params)
            self.xgb_model.fit(X, y, verbose=False)
            logger.info("xgboost_trained")
        except ImportError:
            logger.warning("xgboost_not_available, using extra trees fallback")
            from sklearn.ensemble import ExtraTreesClassifier
            self.xgb_model = ExtraTreesClassifier(
                n_estimators=200, max_depth=20, n_jobs=-1, random_state=42
            )
            self.xgb_model.fit(X, y)

        # Train Random Forest
        self.rf_model = RandomForestClassifier(**self.rf_params)
        self.rf_model.fit(X, y)
        logger.info("random_forest_trained")

        elapsed = time.time() - start_time
        self._is_trained = True

        # Compute training accuracy
        preds = self.predict(X)
        accuracy = float(np.mean(preds == y))

        self._metrics = {
            "training_time_seconds": round(elapsed, 2),
            "training_accuracy": round(accuracy, 4),
            "num_samples": int(X.shape[0]),
            "num_features": int(X.shape[1]),
        }

        logger.info(
            "ensemble_training_complete",
            accuracy=accuracy,
            elapsed=round(elapsed, 2),
        )
        return self._metrics

    def predict(self, X: np.ndarray) -> np.ndarray:
        """
        Predict class labels for the input samples.

        Returns
        -------
        np.ndarray of shape (n_samples,) with integer labels
        """
        probs = self.predict_proba(X)
        return np.argmax(probs, axis=1)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """
        Predict class probabilities using weighted ensemble averaging.

        Returns
        -------
        np.ndarray of shape (n_samples, 5) with probabilities
        """
        if not self._is_trained:
            raise RuntimeError("Model must be trained before prediction")

        if len(X.shape) == 1:
            X = X.reshape(1, -1)

        xgb_proba = self.xgb_model.predict_proba(X)
        rf_proba = self.rf_model.predict_proba(X)

        # Ensure both have the same number of classes
        xgb_proba = self._ensure_classes(xgb_proba)
        rf_proba = self._ensure_classes(rf_proba)

        # Weighted average
        combined = self.xgb_weight * xgb_proba + self.rf_weight * rf_proba
        return combined

    def predict_single(self, features: np.ndarray) -> Tuple[str, float]:
        """
        Predict a single sample and return (label_name, confidence).
        """
        if features.ndim == 1:
            features = features.reshape(1, -1)

        probs = self.predict_proba(features)[0]
        label_idx = int(np.argmax(probs))
        confidence = float(probs[label_idx])
        label_name = CLASS_NAMES[label_idx]

        return label_name, confidence

    def predict_batch(
        self, X: np.ndarray
    ) -> List[Tuple[str, float]]:
        """Predict a batch and return list of (label, confidence) tuples."""
        probs = self.predict_proba(X)
        results = []
        for prob_row in probs:
            idx = int(np.argmax(prob_row))
            results.append((CLASS_NAMES[idx], float(prob_row[idx])))
        return results

    def _ensure_classes(self, proba: np.ndarray) -> np.ndarray:
        """Ensure the probability matrix has exactly NUM_CLASSES columns."""
        if proba.shape[1] == NUM_CLASSES:
            return proba
        # Pad missing classes
        padded = np.zeros((proba.shape[0], NUM_CLASSES), dtype=np.float32)
        cols = min(proba.shape[1], NUM_CLASSES)
        padded[:, :cols] = proba[:, :cols]
        return padded

    def get_feature_importance(self) -> Dict[str, float]:
        """Return averaged feature importances from both models."""
        if not self._is_trained:
            return {}

        xgb_imp = np.zeros(self.rf_model.n_features_in_)
        try:
            if hasattr(self.xgb_model, "feature_importances_"):
                xgb_imp = self.xgb_model.feature_importances_
        except Exception:
            pass

        rf_imp = self.rf_model.feature_importances_

        combined = self.xgb_weight * xgb_imp + self.rf_weight * rf_imp
        combined = combined / (combined.sum() + 1e-10)

        from app.ml.feature_extractor import FEATURE_NAMES
        return {
            name: float(combined[i])
            for i, name in enumerate(FEATURE_NAMES)
            if i < len(combined)
        }

    def save(self, path: str) -> None:
        """Save the ensemble model to disk."""
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        data = {
            "xgb_model": self.xgb_model,
            "rf_model": self.rf_model,
            "xgb_weight": self.xgb_weight,
            "rf_weight": self.rf_weight,
            "is_trained": self._is_trained,
            "version": self.version,
            "metrics": self._metrics,
        }
        joblib.dump(data, path, compress=3)
        logger.info("ensemble_saved", path=path)

    def load(self, path: str) -> bool:
        """Load the ensemble model from disk."""
        if not os.path.exists(path):
            logger.warning("ensemble_file_not_found", path=path)
            return False
        try:
            data = joblib.load(path)
            self.xgb_model = data["xgb_model"]
            self.rf_model = data["rf_model"]
            self.xgb_weight = data.get("xgb_weight", 0.6)
            self.rf_weight = data.get("rf_weight", 0.4)
            self._is_trained = data.get("is_trained", True)
            self.version = data.get("version", "1.0.0")
            self._metrics = data.get("metrics", {})
            logger.info("ensemble_loaded", path=path, version=self.version)
            return True
        except Exception as e:
            logger.error("ensemble_load_failed", path=path, error=str(e))
            return False

    @property
    def is_trained(self) -> bool:
        return self._is_trained

    @property
    def metrics(self) -> Dict[str, float]:
        return self._metrics.copy()
