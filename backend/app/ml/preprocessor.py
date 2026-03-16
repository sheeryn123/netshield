"""
Data preprocessing pipeline for ML models.

Handles scaling, encoding, and transformation of raw feature vectors
into the format expected by the ensemble classifier and autoencoder.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np
import joblib
import structlog

logger = structlog.get_logger(__name__)

# NSL-KDD label mapping
LABEL_MAP = {
    "normal": 0,
    "dos": 1,
    "probe": 2,
    "r2l": 3,
    "u2r": 4,
}
LABEL_NAMES = {v: k for k, v in LABEL_MAP.items()}

# Attack sub-type to category mapping (NSL-KDD)
ATTACK_CATEGORY_MAP = {
    # DoS
    "back": "dos", "land": "dos", "neptune": "dos", "pod": "dos",
    "smurf": "dos", "teardrop": "dos", "apache2": "dos", "udpstorm": "dos",
    "processtable": "dos", "mailbomb": "dos",
    # Probe
    "ipsweep": "probe", "nmap": "probe", "portsweep": "probe",
    "satan": "probe", "mscan": "probe", "saint": "probe",
    # R2L
    "ftp_write": "r2l", "guess_passwd": "r2l", "imap": "r2l",
    "multihop": "r2l", "phf": "r2l", "spy": "r2l", "warezclient": "r2l",
    "warezmaster": "r2l", "xlock": "r2l", "xsnoop": "r2l",
    "snmpgetattack": "r2l", "httptunnel": "r2l", "sendmail": "r2l",
    "named": "r2l", "snmpguess": "r2l", "worm": "r2l",
    # U2R
    "buffer_overflow": "u2r", "loadmodule": "u2r", "perl": "u2r",
    "rootkit": "u2r", "xterm": "u2r", "ps": "u2r", "sqlattack": "u2r",
    # Normal
    "normal": "normal",
}


class Preprocessor:
    """
    Scale and transform feature vectors.

    Uses min-max normalization computed from training data. All features
    are scaled to [0, 1]. Categorical features (protocol_type, service,
    flag) are already encoded as integers by the FeatureExtractor.
    """

    def __init__(self):
        self.feature_min: Optional[np.ndarray] = None
        self.feature_max: Optional[np.ndarray] = None
        self.feature_range: Optional[np.ndarray] = None
        self._is_fitted = False

    def fit(self, X: np.ndarray) -> "Preprocessor":
        """Compute per-feature min and max from training data."""
        self.feature_min = X.min(axis=0).astype(np.float32)
        self.feature_max = X.max(axis=0).astype(np.float32)
        self.feature_range = self.feature_max - self.feature_min
        # Avoid division by zero for constant features
        self.feature_range[self.feature_range == 0] = 1.0
        self._is_fitted = True
        logger.info("preprocessor_fitted", num_features=X.shape[1], samples=X.shape[0])
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Scale features to [0, 1] using fitted min/max."""
        if not self._is_fitted:
            logger.warning("preprocessor_not_fitted, using raw features")
            return X.astype(np.float32)

        scaled = (X - self.feature_min) / self.feature_range
        return np.clip(scaled, 0.0, 1.0).astype(np.float32)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        """Fit and transform in one step."""
        self.fit(X)
        return self.transform(X)

    def inverse_transform(self, X_scaled: np.ndarray) -> np.ndarray:
        """Reverse the scaling transformation."""
        if not self._is_fitted:
            return X_scaled
        return (X_scaled * self.feature_range + self.feature_min).astype(np.float32)

    def save(self, path: str) -> None:
        """Persist the fitted scaler parameters."""
        data = {
            "feature_min": self.feature_min,
            "feature_max": self.feature_max,
            "feature_range": self.feature_range,
            "is_fitted": self._is_fitted,
        }
        joblib.dump(data, path)
        logger.info("preprocessor_saved", path=path)

    def load(self, path: str) -> bool:
        """Load scaler parameters from disk."""
        try:
            data = joblib.load(path)
            self.feature_min = data["feature_min"]
            self.feature_max = data["feature_max"]
            self.feature_range = data["feature_range"]
            self._is_fitted = data["is_fitted"]
            logger.info("preprocessor_loaded", path=path)
            return True
        except Exception as e:
            logger.warning("preprocessor_load_failed", path=path, error=str(e))
            return False

    @property
    def is_fitted(self) -> bool:
        return self._is_fitted

    @staticmethod
    def encode_label(label: str) -> int:
        """Convert a string label to its integer encoding."""
        label_lower = label.strip().lower().rstrip(".")
        # Check if it's a sub-type name
        category = ATTACK_CATEGORY_MAP.get(label_lower)
        if category:
            return LABEL_MAP.get(category, 0)
        return LABEL_MAP.get(label_lower, 0)

    @staticmethod
    def decode_label(code: int) -> str:
        """Convert an integer label back to its string name."""
        return LABEL_NAMES.get(code, "normal")

    @staticmethod
    def encode_labels(labels: List[str]) -> np.ndarray:
        """Encode a list of string labels to integer array."""
        return np.array([Preprocessor.encode_label(l) for l in labels], dtype=np.int64)

    @staticmethod
    def decode_labels(codes: np.ndarray) -> List[str]:
        """Decode an integer array back to string labels."""
        return [Preprocessor.decode_label(int(c)) for c in codes]
