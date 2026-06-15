from __future__ import annotations

import warnings
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from .config import settings

try:
    from tensorflow.keras import Input, Model
    from tensorflow.keras.layers import Dense
    from tensorflow.keras.models import load_model
except Exception:  # pragma: no cover
    Input = None
    Model = None
    Dense = None
    load_model = None


@dataclass
class InferenceResult:
    anomaly_score: float
    attack_probability: float


class ModelService:
    def __init__(self) -> None:
        model_dir = Path(settings.model_dir).resolve()
        self.autoencoder_keras_path = model_dir / "autoencoder.keras"
        self.autoencoder_h5_path = model_dir / "autoencoder.h5"
        self.rf_path = model_dir / "rf.pkl"
        self.scaler_path = model_dir / "scaler.pkl"
        self.rf_scaler_path = model_dir / "rf_scaler.pkl"
        self.threshold_path = model_dir / "threshold.npy"
        self.ae_threshold_path = model_dir / "ae_threshold.npy"
        self.rf_threshold_path = model_dir / "rf_threshold.npy"

        self.autoencoder = None
        self.rf = None
        self.scaler = None
        self.rf_scaler = None
        self.threshold = 0.2
        self.rf_threshold = 0.5

        self._load()

    def _load(self) -> None:
        if self.rf_path.exists():
            self.rf = joblib.load(self.rf_path)

        if self.scaler_path.exists():
            self.scaler = joblib.load(self.scaler_path)

        if self.rf_scaler_path.exists():
            self.rf_scaler = joblib.load(self.rf_scaler_path)

        if self.ae_threshold_path.exists():
            raw = np.load(self.ae_threshold_path)
            self.threshold = float(raw.item() if getattr(
                raw, "ndim", 0) == 0 else raw[0])
        elif self.threshold_path.exists():
            raw = np.load(self.threshold_path)
            self.threshold = float(raw.item() if getattr(
                raw, "ndim", 0) == 0 else raw[0])

        if self.rf_threshold_path.exists():
            try:
                raw = np.load(self.rf_threshold_path)
                self.rf_threshold = float(raw.item() if getattr(
                    raw, "ndim", 0) == 0 else raw[0])
            except Exception:
                self.rf_threshold = 0.5

        if load_model:
            autoencoder_path = (
                self.autoencoder_keras_path
                if self.autoencoder_keras_path.exists()
                else self.autoencoder_h5_path
            )
            if autoencoder_path.exists():
                try:
                    self.autoencoder = load_model(
                        autoencoder_path, compile=False)
                except Exception as exc:
                    warnings.warn(
                        f"Primary autoencoder load failed: {exc}. Trying known-architecture weights load."
                    )
                    self.autoencoder = self._load_weights_only_autoencoder(
                        autoencoder_path)

    def _load_weights_only_autoencoder(self, path: Path):
        if Input is None or Model is None or Dense is None:
            return None

        try:
            input_dim = int(getattr(self.scaler, "n_features_in_", 7))
            inp = Input(shape=(input_dim,))
            x = Dense(64, activation="relu")(inp)
            x = Dense(32, activation="relu")(x)
            x = Dense(16, activation="relu")(x)
            x = Dense(8, activation="relu")(x)
            x = Dense(16, activation="relu")(x)
            x = Dense(32, activation="relu")(x)
            x = Dense(64, activation="relu")(x)
            out = Dense(input_dim, activation="sigmoid")(x)
            model = Model(inp, out)
            model.load_weights(path)
            return model
        except Exception as exc:
            warnings.warn(f"Weights-only autoencoder load failed: {exc}")
            return None

    def infer(self, x: np.ndarray) -> InferenceResult:
        x_infer = self.scaler.transform(x) if self.scaler is not None else x

        if self.autoencoder is None:
            # Fallback behavior when models are not available yet.
            anomaly_score = float(min(1.0, np.mean(x_infer)))
            attack_prob = 0.0
            return InferenceResult(anomaly_score=anomaly_score, attack_probability=attack_prob)

        reconstructed = self.autoencoder.predict(x_infer, verbose=0)
        reconstruction_error = float(
            np.mean(np.power(x_infer - reconstructed, 2), axis=1)[0])

        if reconstruction_error > self.threshold and self.rf is not None:
            x_rf = self.rf_scaler.transform(
                x) if self.rf_scaler is not None else x
            probs = self.rf.predict_proba(x_rf)[0]
            classes = list(getattr(self.rf, "classes_", []))
            if len(probs) == 1 and len(classes) == 1:
                attack_prob = 1.0 if classes[0] == 1 else 0.0
            elif 1 in classes:
                attack_prob = float(probs[classes.index(1)])
            else:
                attack_prob = float(probs[min(1, len(probs) - 1)])
        else:
            attack_prob = 0.0

        anomaly_score = min(1.0, reconstruction_error /
                            max(self.threshold, 1e-6))
        return InferenceResult(anomaly_score=float(anomaly_score), attack_probability=attack_prob)


model_service = ModelService()
