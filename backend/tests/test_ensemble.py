"""Tests for the ensemble classifier (XGBoost + Random Forest)."""

import os
import tempfile

import numpy as np
import pytest

from app.ml.ensemble_classifier import EnsembleClassifier, CLASS_NAMES, NUM_CLASSES


class TestEnsembleClassifier:
    def setup_method(self):
        self.classifier = EnsembleClassifier()

    def test_train_and_predict(self, sample_training_data):
        X, y = sample_training_data
        metrics = self.classifier.train(X, y)

        assert self.classifier.is_trained
        assert "training_time_seconds" in metrics
        assert "training_accuracy" in metrics
        assert metrics["training_accuracy"] > 0.5

    def test_predict_before_training_raises(self):
        X = np.random.rand(5, 41).astype(np.float32)
        with pytest.raises(RuntimeError, match="must be trained"):
            self.classifier.predict(X)

    def test_predict_proba_shape(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        proba = self.classifier.predict_proba(X[:10])
        assert proba.shape == (10, NUM_CLASSES)
        # Each row should sum to approximately 1
        row_sums = proba.sum(axis=1)
        for s in row_sums:
            assert s == pytest.approx(1.0, abs=0.01)

    def test_predict_single(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        label, confidence = self.classifier.predict_single(X[0])
        assert label in CLASS_NAMES
        assert 0.0 <= confidence <= 1.0

    def test_predict_batch(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        results = self.classifier.predict_batch(X[:5])
        assert len(results) == 5
        for label, confidence in results:
            assert label in CLASS_NAMES
            assert 0.0 <= confidence <= 1.0

    def test_save_and_load(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "model.pkl")
            self.classifier.save(path)

            new_classifier = EnsembleClassifier()
            loaded = new_classifier.load(path)
            assert loaded is True
            assert new_classifier.is_trained

            # Verify predictions match
            pred_original = self.classifier.predict(X[:5])
            pred_loaded = new_classifier.predict(X[:5])
            np.testing.assert_array_equal(pred_original, pred_loaded)

    def test_load_nonexistent_file(self):
        result = self.classifier.load("/nonexistent/model.pkl")
        assert result is False

    def test_feature_importance(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        importance = self.classifier.get_feature_importance()
        assert isinstance(importance, dict)
        assert len(importance) > 0
        assert all(isinstance(v, float) for v in importance.values())

    def test_feature_importance_before_training(self):
        importance = self.classifier.get_feature_importance()
        assert importance == {}

    def test_custom_weights(self, sample_training_data):
        X, y = sample_training_data
        classifier = EnsembleClassifier(xgb_weight=0.8, rf_weight=0.2)
        classifier.train(X, y)

        assert classifier.xgb_weight == 0.8
        assert classifier.rf_weight == 0.2

    def test_metrics_property(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        metrics = self.classifier.metrics
        assert "training_accuracy" in metrics
        assert "num_samples" in metrics
        assert metrics["num_samples"] == X.shape[0]

    def test_single_sample_prediction(self, sample_training_data):
        X, y = sample_training_data
        self.classifier.train(X, y)

        # 1D input
        label, conf = self.classifier.predict_single(X[0])
        assert label in CLASS_NAMES

    def test_version(self):
        assert self.classifier.version == "1.0.0"
