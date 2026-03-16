"""
Model evaluation utilities.

Provides comprehensive metrics computation for both the ensemble
classifier and the anomaly autoencoder.
"""

from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
    precision_recall_curve,
    auc,
)
import structlog

logger = structlog.get_logger(__name__)

CLASS_NAMES = ["normal", "dos", "probe", "r2l", "u2r"]


class ModelEvaluator:
    """Compute and format evaluation metrics for ML models."""

    def evaluate_classifier(
        self,
        y_true: np.ndarray,
        y_pred: np.ndarray,
        y_proba: Optional[np.ndarray] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate a multi-class classifier.

        Returns a dict with accuracy, per-class and macro/weighted
        precision, recall, F1, and the confusion matrix.
        """
        accuracy = float(accuracy_score(y_true, y_pred))

        precision_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
        recall_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
        f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

        precision_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
        recall_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
        f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

        cm = confusion_matrix(y_true, y_pred).tolist()

        # Per-class metrics
        per_class = {}
        unique_classes = sorted(set(y_true) | set(y_pred))
        for cls_idx in unique_classes:
            if cls_idx < len(CLASS_NAMES):
                cls_name = CLASS_NAMES[cls_idx]
            else:
                cls_name = f"class_{cls_idx}"

            cls_mask_true = y_true == cls_idx
            cls_mask_pred = y_pred == cls_idx

            tp = int(np.sum(cls_mask_true & cls_mask_pred))
            fp = int(np.sum(~cls_mask_true & cls_mask_pred))
            fn = int(np.sum(cls_mask_true & ~cls_mask_pred))
            tn = int(np.sum(~cls_mask_true & ~cls_mask_pred))

            cls_precision = tp / max(tp + fp, 1)
            cls_recall = tp / max(tp + fn, 1)
            cls_f1 = 2 * cls_precision * cls_recall / max(cls_precision + cls_recall, 1e-10)

            per_class[cls_name] = {
                "precision": round(cls_precision, 4),
                "recall": round(cls_recall, 4),
                "f1": round(cls_f1, 4),
                "support": int(cls_mask_true.sum()),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
            }

        metrics = {
            "accuracy": round(accuracy, 4),
            "precision_macro": round(precision_macro, 4),
            "recall_macro": round(recall_macro, 4),
            "f1_macro": round(f1_macro, 4),
            "precision_weighted": round(precision_weighted, 4),
            "recall_weighted": round(recall_weighted, 4),
            "f1_weighted": round(f1_weighted, 4),
            "confusion_matrix": cm,
            "per_class": per_class,
            "total_samples": int(len(y_true)),
        }

        # ROC AUC if probabilities are available
        if y_proba is not None:
            try:
                if y_proba.shape[1] == 2:
                    roc = float(roc_auc_score(y_true, y_proba[:, 1]))
                else:
                    roc = float(roc_auc_score(
                        y_true, y_proba, multi_class="ovr", average="macro"
                    ))
                metrics["roc_auc"] = round(roc, 4)
            except Exception:
                pass

        logger.info(
            "classifier_evaluated",
            accuracy=accuracy,
            f1_macro=f1_macro,
            samples=len(y_true),
        )
        return metrics

    def evaluate_anomaly_detector(
        self,
        y_true: np.ndarray,
        anomaly_scores: np.ndarray,
        is_anomaly: np.ndarray,
        normal_label: int = 0,
    ) -> Dict[str, Any]:
        """
        Evaluate the anomaly detector.

        Treats all non-normal labels as anomalies for binary evaluation.
        """
        # Binary ground truth: 0 = normal, 1 = anomaly
        y_binary = (y_true != normal_label).astype(int)
        pred_binary = is_anomaly.astype(int)

        accuracy = float(accuracy_score(y_binary, pred_binary))
        precision = float(precision_score(y_binary, pred_binary, zero_division=0))
        recall = float(recall_score(y_binary, pred_binary, zero_division=0))
        f1 = float(f1_score(y_binary, pred_binary, zero_division=0))

        cm = confusion_matrix(y_binary, pred_binary).tolist()

        tp = int(np.sum((y_binary == 1) & (pred_binary == 1)))
        fp = int(np.sum((y_binary == 0) & (pred_binary == 1)))
        fn = int(np.sum((y_binary == 1) & (pred_binary == 0)))
        tn = int(np.sum((y_binary == 0) & (pred_binary == 0)))

        # False positive rate
        fpr = fp / max(fp + tn, 1)

        # Detection rate
        detection_rate = tp / max(tp + fn, 1)

        # AUC from scores
        try:
            roc = float(roc_auc_score(y_binary, anomaly_scores))
        except Exception:
            roc = 0.0

        # Precision-Recall AUC
        try:
            pr_prec, pr_rec, _ = precision_recall_curve(y_binary, anomaly_scores)
            pr_auc = float(auc(pr_rec, pr_prec))
        except Exception:
            pr_auc = 0.0

        metrics = {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "detection_rate": round(detection_rate, 4),
            "false_positive_rate": round(fpr, 4),
            "roc_auc": round(roc, 4),
            "pr_auc": round(pr_auc, 4),
            "confusion_matrix": cm,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "total_samples": int(len(y_true)),
            "total_anomalies": int(y_binary.sum()),
            "detected_anomalies": int(pred_binary.sum()),
        }

        logger.info(
            "anomaly_detector_evaluated",
            accuracy=accuracy,
            detection_rate=detection_rate,
            fpr=fpr,
        )
        return metrics

    def compare_models(
        self, metrics_list: List[Dict[str, Any]], model_names: List[str]
    ) -> Dict[str, Any]:
        """Compare evaluation metrics across multiple models."""
        comparison = {"models": {}}

        for name, metrics in zip(model_names, metrics_list):
            comparison["models"][name] = {
                k: v for k, v in metrics.items()
                if isinstance(v, (int, float))
            }

        # Determine best model by F1 score
        best_model = max(
            zip(model_names, metrics_list),
            key=lambda x: x[1].get("f1_macro", x[1].get("f1", 0)),
        )
        comparison["best_model"] = best_model[0]
        comparison["best_f1"] = best_model[1].get("f1_macro", best_model[1].get("f1", 0))

        return comparison
