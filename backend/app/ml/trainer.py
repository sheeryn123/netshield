"""
Training pipeline for ML models.

Supports training on NSL-KDD format CSV datasets, cross-validation,
and model persistence. Can retrain models incrementally with new data.
"""

import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, StratifiedKFold
import structlog

from app.ml.preprocessor import Preprocessor, LABEL_MAP, ATTACK_CATEGORY_MAP
from app.ml.feature_extractor import FEATURE_NAMES, NUM_FEATURES
from app.ml.ensemble_classifier import EnsembleClassifier
from app.ml.autoencoder import AnomalyAutoencoder
from app.ml.evaluator import ModelEvaluator

logger = structlog.get_logger(__name__)

# NSL-KDD column names
NSL_KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty_level",
]

# Encoding maps for categorical columns in NSL-KDD
PROTOCOL_ENCODE = {"tcp": 0, "udp": 1, "icmp": 2}
SERVICE_ENCODE = {
    "http": 0, "smtp": 1, "finger": 2, "domain_u": 3, "auth": 4,
    "telnet": 5, "ftp": 6, "eco_i": 7, "ntp_u": 8, "ecr_i": 9,
    "other": 10, "private": 11, "pop_3": 12, "ftp_data": 13, "rje": 14,
    "time": 15, "mtp": 16, "link": 17, "remote_job": 18, "gopher": 19,
    "ssh": 20, "name": 21, "whois": 22, "domain": 23, "login": 24,
    "imap4": 25, "daytime": 26, "ctf": 27, "nntp": 28, "shell": 29,
    "IRC": 30, "nnsp": 31, "http_443": 32, "exec": 33, "printer": 34,
    "efs": 35, "courier": 36, "uucp": 37, "klogin": 38, "kshell": 39,
    "echo": 40, "discard": 41, "systat": 42, "supdup": 43, "iso_tsap": 44,
    "hostnames": 45, "csnet_ns": 46, "pop_2": 47, "sunrpc": 48,
    "uucp_path": 49, "netbios_ns": 50, "netbios_ssn": 51, "netbios_dgm": 52,
    "sql_net": 53, "vmnet": 54, "bgp": 55, "Z39_50": 56, "ldap": 57,
    "netstat": 58, "urh_i": 59, "X11": 60, "pm_dump": 61,
    "tftp_u": 62, "tim_i": 63, "red_i": 64, "icmp": 65,
    "harvest": 66, "aol": 67, "http_2784": 68, "http_8001": 69,
    "urp_i": 70,
}
FLAG_ENCODE = {
    "SF": 0, "S0": 1, "REJ": 2, "RSTR": 3, "RSTO": 4, "SH": 5,
    "S1": 6, "S2": 7, "RSTOS0": 8, "S3": 9, "OTH": 10,
}


class TrainingPipeline:
    """
    End-to-end training pipeline for the ensemble classifier and
    anomaly autoencoder.
    """

    def __init__(
        self,
        model_dir: str = "./models",
        test_size: float = 0.2,
        random_state: int = 42,
    ):
        self.model_dir = model_dir
        self.test_size = test_size
        self.random_state = random_state
        self.preprocessor = Preprocessor()
        self.classifier = EnsembleClassifier()
        self.autoencoder = AnomalyAutoencoder()
        self.evaluator = ModelEvaluator()

    def load_nsl_kdd(self, filepath: str) -> Tuple[np.ndarray, np.ndarray]:
        """
        Load and parse an NSL-KDD format CSV file.

        Returns
        -------
        X : np.ndarray of shape (n_samples, 41)
        y : np.ndarray of shape (n_samples,) with integer labels
        """
        logger.info("loading_dataset", path=filepath)

        df = pd.read_csv(filepath, header=None, names=NSL_KDD_COLUMNS)
        logger.info("dataset_loaded", rows=len(df), columns=len(df.columns))

        # Encode categorical features
        df["protocol_type"] = df["protocol_type"].map(PROTOCOL_ENCODE).fillna(0).astype(int)
        df["service"] = df["service"].map(SERVICE_ENCODE).fillna(10).astype(int)
        df["flag"] = df["flag"].map(FLAG_ENCODE).fillna(10).astype(int)

        # Encode labels to 5-class categories
        df["label_clean"] = df["label"].str.strip().str.lower().str.rstrip(".")
        df["category"] = df["label_clean"].map(ATTACK_CATEGORY_MAP).fillna("normal")
        y_str = df["category"].values
        y = np.array([LABEL_MAP.get(l, 0) for l in y_str], dtype=np.int64)

        # Extract feature columns (first 41)
        feature_cols = NSL_KDD_COLUMNS[:41]
        X = df[feature_cols].values.astype(np.float32)

        logger.info(
            "dataset_prepared",
            samples=X.shape[0],
            features=X.shape[1],
            class_distribution={name: int((y == idx).sum()) for name, idx in LABEL_MAP.items()},
        )
        return X, y

    def train_all(
        self,
        X: np.ndarray,
        y: np.ndarray,
        cv_folds: int = 0,
    ) -> Dict[str, Any]:
        """
        Train both the ensemble classifier and autoencoder.

        Parameters
        ----------
        X : feature matrix
        y : label vector
        cv_folds : if > 0, perform k-fold cross-validation

        Returns
        -------
        dict with all training and evaluation metrics
        """
        results = {}
        start = time.time()

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y,
            test_size=self.test_size,
            random_state=self.random_state,
            stratify=y,
        )

        # Fit preprocessor
        X_train_scaled = self.preprocessor.fit_transform(X_train)
        X_test_scaled = self.preprocessor.transform(X_test)

        # --- Train ensemble classifier ---
        classifier_metrics = self.classifier.train(X_train_scaled, y_train)
        results["classifier_training"] = classifier_metrics

        # Evaluate classifier
        y_pred = self.classifier.predict(X_test_scaled)
        eval_metrics = self.evaluator.evaluate_classifier(y_test, y_pred)
        results["classifier_evaluation"] = eval_metrics

        # Cross-validation
        if cv_folds > 0:
            cv_results = self._cross_validate(X, y, cv_folds)
            results["cross_validation"] = cv_results

        # --- Train autoencoder on normal traffic ---
        normal_mask = y_train == 0  # normal = 0
        X_normal = X_train_scaled[normal_mask]

        if len(X_normal) > 100:
            ae_metrics = self.autoencoder.train(X_normal)
            results["autoencoder_training"] = ae_metrics

            # Evaluate autoencoder
            ae_scores, ae_flags = self.autoencoder.predict(X_test_scaled)
            ae_eval = self.evaluator.evaluate_anomaly_detector(
                y_test, ae_scores, ae_flags, normal_label=0
            )
            results["autoencoder_evaluation"] = ae_eval
        else:
            logger.warning("insufficient_normal_samples", count=len(X_normal))

        # Save all models
        self._save_models()

        total_time = time.time() - start
        results["total_training_time_seconds"] = round(total_time, 2)

        logger.info("training_pipeline_complete", total_time=round(total_time, 2))
        return results

    def _cross_validate(
        self, X: np.ndarray, y: np.ndarray, n_folds: int
    ) -> Dict[str, Any]:
        """Perform stratified k-fold cross-validation."""
        logger.info("cross_validation_start", folds=n_folds)

        skf = StratifiedKFold(n_splits=n_folds, shuffle=True, random_state=self.random_state)
        fold_metrics = []

        for fold_idx, (train_idx, val_idx) in enumerate(skf.split(X, y)):
            X_fold_train = X[train_idx]
            y_fold_train = y[train_idx]
            X_fold_val = X[val_idx]
            y_fold_val = y[val_idx]

            # Scale
            fold_preprocessor = Preprocessor()
            X_ft = fold_preprocessor.fit_transform(X_fold_train)
            X_fv = fold_preprocessor.transform(X_fold_val)

            # Train
            fold_classifier = EnsembleClassifier()
            fold_classifier.train(X_ft, y_fold_train)

            # Evaluate
            y_pred = fold_classifier.predict(X_fv)
            metrics = self.evaluator.evaluate_classifier(y_fold_val, y_pred)
            fold_metrics.append(metrics)

            logger.info(
                "cv_fold_complete",
                fold=fold_idx + 1,
                accuracy=metrics.get("accuracy"),
            )

        # Average metrics
        avg_metrics = {}
        for key in fold_metrics[0]:
            if isinstance(fold_metrics[0][key], (int, float)):
                values = [fm[key] for fm in fold_metrics]
                avg_metrics[f"mean_{key}"] = round(np.mean(values), 4)
                avg_metrics[f"std_{key}"] = round(np.std(values), 4)

        return avg_metrics

    def train_from_file(self, filepath: str, cv_folds: int = 0) -> Dict[str, Any]:
        """Load data from file and run the full training pipeline."""
        X, y = self.load_nsl_kdd(filepath)
        return self.train_all(X, y, cv_folds=cv_folds)

    def incremental_update(
        self, X_new: np.ndarray, y_new: np.ndarray
    ) -> Dict[str, Any]:
        """
        Update models with new data. For tree-based models this retrains
        from scratch combining old knowledge with new observations.
        """
        if not self.classifier.is_trained:
            return self.train_all(X_new, y_new)

        logger.info("incremental_update", new_samples=X_new.shape[0])

        X_scaled = self.preprocessor.transform(X_new)
        metrics = self.classifier.train(X_scaled, y_new)

        # Update autoencoder with new normal samples
        normal_mask = y_new == 0
        X_normal_new = X_scaled[normal_mask]
        if len(X_normal_new) > 50:
            ae_metrics = self.autoencoder.train(X_normal_new)
            metrics["autoencoder_update"] = ae_metrics

        self._save_models()
        return metrics

    def _save_models(self) -> None:
        """Persist all models and the preprocessor."""
        os.makedirs(self.model_dir, exist_ok=True)

        self.classifier.save(os.path.join(self.model_dir, "ensemble_model.pkl"))
        self.autoencoder.save(os.path.join(self.model_dir, "autoencoder.pth"))
        self.preprocessor.save(os.path.join(self.model_dir, "preprocessor.pkl"))

        logger.info("models_saved", dir=self.model_dir)

    def load_models(self) -> bool:
        """Load all models from disk."""
        ok = True
        ok &= self.classifier.load(os.path.join(self.model_dir, "ensemble_model.pkl"))
        ok &= self.autoencoder.load(os.path.join(self.model_dir, "autoencoder.pth"))
        ok &= self.preprocessor.load(os.path.join(self.model_dir, "preprocessor.pkl"))
        return ok
