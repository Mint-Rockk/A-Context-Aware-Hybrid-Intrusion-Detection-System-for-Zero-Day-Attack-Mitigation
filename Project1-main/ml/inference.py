from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from tensorflow.keras.models import load_model


@dataclass
class InferenceOutput:
    anomaly_score: float
    attack_probability: float


class VigilixInference:
    def __init__(self, model_dir: str = "models") -> None:
        md = Path(model_dir)
        self.autoencoder = load_model(md / "autoencoder.h5")
        self.rf = joblib.load(md / "rf.pkl")
        self.scaler = joblib.load(md / "scaler.pkl")
        self.threshold = float(np.load(md / "threshold.npy"))

    def predict(self, feature_vector: list[float]) -> InferenceOutput:
        x = np.array([feature_vector], dtype=float)
        x_scaled = self.scaler.transform(x)

        recon = self.autoencoder.predict(x_scaled, verbose=0)
        err = float(np.mean(np.power(x_scaled - recon, 2), axis=1)[0])

        if err > self.threshold:
            prob = float(self.rf.predict_proba(x_scaled)[0][1])
        else:
            prob = 0.0

        anomaly_score = min(1.0, err / max(self.threshold, 1e-6))
        return InferenceOutput(anomaly_score=float(anomaly_score), attack_probability=prob)
