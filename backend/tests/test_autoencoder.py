"""Tests for the anomaly detection autoencoder."""

import os
import tempfile

import numpy as np
import pytest

from app.ml.autoencoder import AnomalyAutoencoder


class TestAnomalyAutoencoder:
    def setup_method(self):
        self.autoencoder = AnomalyAutoencoder(
            encoding_dim=8,
            hidden_dims=[20, 14],
            epochs=5,
            batch_size=64,
        )

    def test_train_on_normal_data(self, normal_training_data):
        metrics = self.autoencoder.train(normal_training_data)
        assert self.autoencoder.is_trained
        assert "threshold" in metrics
        assert metrics["threshold"] > 0

    def test_predict_before_training_raises(self):
        X = np.random.rand(5, 41).astype(np.float32)
        with pytest.raises(RuntimeError, match="must be trained"):
            self.autoencoder.predict(X)

    def test_predict_normal_data(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        scores, flags = self.autoencoder.predict(normal_training_data[:10])

        assert scores.shape == (10,)
        assert flags.shape == (10,)
        assert all(0.0 <= s <= 1.0 for s in scores)
        # Most normal data should NOT be flagged as anomaly
        normal_fraction = 1.0 - flags.mean()
        assert normal_fraction > 0.5

    def test_predict_anomalous_data(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        # Create obviously anomalous data
        anomalous = np.ones((10, 41), dtype=np.float32) * 5.0
        scores, flags = self.autoencoder.predict(anomalous)

        assert scores.shape == (10,)
        # Anomalous data should have higher scores
        normal_scores, _ = self.autoencoder.predict(normal_training_data[:10])
        assert scores.mean() > normal_scores.mean()

    def test_predict_single(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        score, is_anomaly = self.autoencoder.predict_single(normal_training_data[0])

        assert isinstance(score, float)
        assert isinstance(is_anomaly, bool)
        assert 0.0 <= score <= 1.0

    def test_save_and_load(self, normal_training_data):
        self.autoencoder.train(normal_training_data)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "autoencoder.pth")
            self.autoencoder.save(path)

            new_ae = AnomalyAutoencoder()
            loaded = new_ae.load(path)
            assert loaded is True
            assert new_ae.is_trained

            # Verify predictions are similar
            scores1, _ = self.autoencoder.predict(normal_training_data[:5])
            scores2, _ = new_ae.predict(normal_training_data[:5])
            np.testing.assert_allclose(scores1, scores2, atol=0.1)

    def test_load_nonexistent_file(self):
        result = self.autoencoder.load("/nonexistent/model.pth")
        assert result is False

    def test_get_encoding(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        encoding = self.autoencoder.get_encoding(normal_training_data[:5])
        assert encoding.shape[0] == 5
        assert encoding.shape[1] <= 41

    def test_metrics_property(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        metrics = self.autoencoder.metrics
        assert "threshold" in metrics
        assert "num_samples" in metrics

    def test_threshold_setting(self, normal_training_data):
        ae = AnomalyAutoencoder(threshold=0.9)
        ae.train(normal_training_data)
        # Threshold should be recomputed during training
        assert ae.threshold > 0

    def test_batch_prediction(self, normal_training_data):
        self.autoencoder.train(normal_training_data)
        X_batch = normal_training_data[:50]
        scores, flags = self.autoencoder.predict(X_batch)
        assert scores.shape == (50,)
        assert flags.shape == (50,)
