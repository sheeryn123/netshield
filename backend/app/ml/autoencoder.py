"""
Autoencoder-based anomaly detector for identifying unknown threats.

Trained on normal traffic only; high reconstruction error indicates
anomalous packets that don't match learned normal patterns.
"""

import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import structlog

logger = structlog.get_logger(__name__)

NUM_FEATURES = 41


class AnomalyAutoencoder:
    """
    PyTorch autoencoder trained on normal traffic for anomaly detection.
    Falls back to a statistical reconstruction method if PyTorch is
    not available.
    """

    def __init__(
        self,
        encoding_dim: int = 14,
        hidden_dims: Optional[List[int]] = None,
        threshold: float = 0.85,
        learning_rate: float = 1e-3,
        epochs: int = 50,
        batch_size: int = 256,
    ):
        self.encoding_dim = encoding_dim
        self.hidden_dims = hidden_dims or [32, 20]
        self.threshold = threshold
        self.learning_rate = learning_rate
        self.epochs = epochs
        self.batch_size = batch_size
        self.model = None
        self._is_trained = False
        self._metrics: Dict[str, float] = {}
        self._torch_available = False
        self._mean: Optional[np.ndarray] = None
        self._std: Optional[np.ndarray] = None
        self._cov_inv: Optional[np.ndarray] = None

        try:
            import torch
            import torch.nn as nn
            self._torch_available = True
        except ImportError:
            logger.info("pytorch_not_available, using statistical fallback")

    def _build_model(self, input_dim: int):
        """Build the PyTorch autoencoder architecture."""
        import torch
        import torch.nn as nn

        encoder_layers = []
        prev_dim = input_dim
        for hidden_dim in self.hidden_dims:
            encoder_layers.extend([
                nn.Linear(prev_dim, hidden_dim),
                nn.BatchNorm1d(hidden_dim),
                nn.ReLU(),
                nn.Dropout(0.2),
            ])
            prev_dim = hidden_dim

        encoder_layers.append(nn.Linear(prev_dim, self.encoding_dim))
        encoder_layers.append(nn.ReLU())

        decoder_layers = []
        prev_dim = self.encoding_dim
        for hidden_dim in reversed(self.hidden_dims):
            decoder_layers.extend([
                nn.Linear(prev_dim, hidden_dim),
                nn.BatchNorm1d(hidden_dim),
                nn.ReLU(),
                nn.Dropout(0.2),
            ])
            prev_dim = hidden_dim

        decoder_layers.append(nn.Linear(prev_dim, input_dim))
        decoder_layers.append(nn.Sigmoid())

        class Autoencoder(nn.Module):
            def __init__(self, encoder_layers, decoder_layers):
                super().__init__()
                self.encoder = nn.Sequential(*encoder_layers)
                self.decoder = nn.Sequential(*decoder_layers)

            def forward(self, x):
                encoded = self.encoder(x)
                decoded = self.decoder(encoded)
                return decoded

            def encode(self, x):
                return self.encoder(x)

        self.model = Autoencoder(encoder_layers, decoder_layers)
        return self.model

    def train(self, X_normal: np.ndarray) -> Dict[str, Any]:
        """
        Train the autoencoder on normal traffic samples only.

        Parameters
        ----------
        X_normal : np.ndarray of shape (n_samples, n_features)
            Feature vectors that represent normal (benign) traffic.

        Returns
        -------
        dict with training metrics
        """
        logger.info("autoencoder_training_start", samples=X_normal.shape[0])
        start_time = time.time()

        if self._torch_available:
            return self._train_torch(X_normal, start_time)
        else:
            return self._train_statistical(X_normal, start_time)

    def _train_torch(self, X_normal: np.ndarray, start_time: float) -> Dict[str, Any]:
        """Train using PyTorch."""
        import torch
        import torch.nn as nn
        from torch.utils.data import DataLoader, TensorDataset

        input_dim = X_normal.shape[1]
        self._build_model(input_dim)

        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model.to(device)

        X_tensor = torch.FloatTensor(X_normal).to(device)
        dataset = TensorDataset(X_tensor, X_tensor)
        loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True)

        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.learning_rate)
        scheduler = torch.optim.lr_scheduler.StepLR(optimizer, step_size=15, gamma=0.5)
        criterion = nn.MSELoss()

        self.model.train()
        epoch_losses = []

        for epoch in range(self.epochs):
            total_loss = 0.0
            num_batches = 0

            for batch_x, _ in loader:
                optimizer.zero_grad()
                reconstructed = self.model(batch_x)
                loss = criterion(reconstructed, batch_x)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), max_norm=1.0)
                optimizer.step()
                total_loss += loss.item()
                num_batches += 1

            avg_loss = total_loss / max(num_batches, 1)
            epoch_losses.append(avg_loss)
            scheduler.step()

            if (epoch + 1) % 10 == 0:
                logger.info(
                    "autoencoder_epoch",
                    epoch=epoch + 1,
                    loss=round(avg_loss, 6),
                )

        # Compute threshold from training data reconstruction errors
        self.model.eval()
        with torch.no_grad():
            reconstructed = self.model(X_tensor)
            errors = torch.mean((X_tensor - reconstructed) ** 2, dim=1).cpu().numpy()

        # Set threshold at 95th percentile of normal reconstruction errors
        self.threshold = float(np.percentile(errors, 95))

        elapsed = time.time() - start_time
        self._is_trained = True
        self._metrics = {
            "training_time_seconds": round(elapsed, 2),
            "final_loss": round(epoch_losses[-1], 6),
            "threshold": round(self.threshold, 6),
            "num_samples": int(X_normal.shape[0]),
            "device": str(device),
        }

        logger.info(
            "autoencoder_training_complete",
            threshold=self.threshold,
            elapsed=round(elapsed, 2),
        )
        return self._metrics

    def _train_statistical(self, X_normal: np.ndarray, start_time: float) -> Dict[str, Any]:
        """Statistical fallback: learn mean/covariance for Mahalanobis distance."""
        self._mean = np.mean(X_normal, axis=0)
        self._std = np.std(X_normal, axis=0)
        self._std[self._std == 0] = 1.0

        # Covariance-based approach
        X_centered = X_normal - self._mean
        cov = np.cov(X_centered.T) + np.eye(X_normal.shape[1]) * 1e-6
        self._cov_inv = np.linalg.inv(cov)

        # Compute distances on training data for threshold
        distances = self._mahalanobis_batch(X_normal)
        self.threshold = float(np.percentile(distances, 95))

        elapsed = time.time() - start_time
        self._is_trained = True
        self._metrics = {
            "training_time_seconds": round(elapsed, 2),
            "threshold": round(self.threshold, 6),
            "num_samples": int(X_normal.shape[0]),
            "method": "statistical",
        }
        logger.info("autoencoder_statistical_trained", threshold=self.threshold)
        return self._metrics

    def _mahalanobis_batch(self, X: np.ndarray) -> np.ndarray:
        """Compute Mahalanobis distance for a batch of samples."""
        diff = X - self._mean
        left = diff @ self._cov_inv
        distances = np.sqrt(np.sum(left * diff, axis=1))
        return distances

    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """
        Compute anomaly scores and binary anomaly flags.

        Returns
        -------
        anomaly_scores : np.ndarray of shape (n_samples,)
            Reconstruction error (or Mahalanobis distance).
        is_anomaly : np.ndarray of shape (n_samples,) of bool
        """
        if not self._is_trained:
            raise RuntimeError("Model must be trained before prediction")

        if X.ndim == 1:
            X = X.reshape(1, -1)

        if self._torch_available and self.model is not None:
            return self._predict_torch(X)
        else:
            return self._predict_statistical(X)

    def _predict_torch(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Predict using PyTorch autoencoder."""
        import torch

        self.model.eval()
        device = next(self.model.parameters()).device

        with torch.no_grad():
            X_tensor = torch.FloatTensor(X).to(device)
            reconstructed = self.model(X_tensor)
            errors = torch.mean(
                (X_tensor - reconstructed) ** 2, dim=1
            ).cpu().numpy()

        is_anomaly = errors > self.threshold
        # Normalize scores to [0, 1] range
        max_error = max(self.threshold * 3, errors.max())
        scores = np.clip(errors / max_error, 0.0, 1.0)

        return scores.astype(np.float32), is_anomaly

    def _predict_statistical(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Predict using Mahalanobis distance."""
        distances = self._mahalanobis_batch(X)
        is_anomaly = distances > self.threshold
        max_dist = max(self.threshold * 3, distances.max())
        scores = np.clip(distances / max_dist, 0.0, 1.0)
        return scores.astype(np.float32), is_anomaly

    def predict_single(self, features: np.ndarray) -> Tuple[float, bool]:
        """Predict anomaly for a single sample."""
        scores, flags = self.predict(features.reshape(1, -1))
        return float(scores[0]), bool(flags[0])

    def get_encoding(self, X: np.ndarray) -> np.ndarray:
        """Get the latent encoding of input samples (PyTorch only)."""
        if not self._torch_available or self.model is None:
            # Return PCA-like projection as fallback
            if self._mean is not None:
                centered = X - self._mean
                return centered[:, : self.encoding_dim]
            return X[:, : self.encoding_dim]

        import torch
        self.model.eval()
        device = next(self.model.parameters()).device
        with torch.no_grad():
            X_tensor = torch.FloatTensor(X).to(device)
            encoded = self.model.encode(X_tensor)
            return encoded.cpu().numpy()

    def save(self, path: str) -> None:
        """Save the autoencoder to disk."""
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)

        if self._torch_available and self.model is not None:
            import torch
            data = {
                "model_state_dict": self.model.state_dict(),
                "threshold": self.threshold,
                "encoding_dim": self.encoding_dim,
                "hidden_dims": self.hidden_dims,
                "metrics": self._metrics,
                "is_trained": self._is_trained,
                "method": "torch",
            }
            torch.save(data, path)
        else:
            import joblib
            data = {
                "mean": self._mean,
                "std": self._std,
                "cov_inv": self._cov_inv,
                "threshold": self.threshold,
                "metrics": self._metrics,
                "is_trained": self._is_trained,
                "method": "statistical",
            }
            joblib.dump(data, path)

        logger.info("autoencoder_saved", path=path)

    def load(self, path: str) -> bool:
        """Load the autoencoder from disk."""
        if not os.path.exists(path):
            return False

        try:
            if self._torch_available:
                import torch
                data = torch.load(path, map_location="cpu", weights_only=False)
                if data.get("method") == "torch":
                    self.encoding_dim = data["encoding_dim"]
                    self.hidden_dims = data["hidden_dims"]
                    self._build_model(NUM_FEATURES)
                    self.model.load_state_dict(data["model_state_dict"])
                    self.model.eval()
                    self.threshold = data["threshold"]
                    self._metrics = data.get("metrics", {})
                    self._is_trained = True
                    logger.info("autoencoder_loaded", path=path, method="torch")
                    return True

            # Try loading statistical fallback
            import joblib
            data = joblib.load(path)
            self._mean = data["mean"]
            self._std = data["std"]
            self._cov_inv = data["cov_inv"]
            self.threshold = data["threshold"]
            self._metrics = data.get("metrics", {})
            self._is_trained = True
            logger.info("autoencoder_loaded", path=path, method="statistical")
            return True

        except Exception as e:
            logger.error("autoencoder_load_failed", path=path, error=str(e))
            return False

    @property
    def is_trained(self) -> bool:
        return self._is_trained

    @property
    def metrics(self) -> Dict[str, float]:
        return self._metrics.copy()
