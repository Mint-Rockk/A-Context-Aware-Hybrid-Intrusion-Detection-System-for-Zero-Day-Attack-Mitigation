from __future__ import annotations

from pathlib import Path

import joblib

from train import build_autoencoder


def main(model_dir: str = "models") -> None:
    md = Path(model_dir)
    h5_path = md / "autoencoder.h5"
    keras_path = md / "autoencoder.keras"
    scaler_path = md / "scaler.pkl"

    if not h5_path.exists():
        raise FileNotFoundError(f"Missing {h5_path}")
    if not scaler_path.exists():
        raise FileNotFoundError(f"Missing {scaler_path}")

    scaler = joblib.load(scaler_path)
    input_dim = int(getattr(scaler, "n_features_in_", 7))

    model = build_autoencoder(input_dim)
    model.load_weights(h5_path)
    model.save(keras_path)
    print({"saved": str(keras_path), "input_dim": input_dim})


if __name__ == "__main__":
    main()
