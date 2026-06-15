from __future__ import annotations

from pathlib import Path

import joblib
from tensorflow.keras import Input, Model
from tensorflow.keras.layers import Dense

MODEL_DIR = Path('/Users/apple/Desktop/Vigilix/ml/models')


def build_autoencoder(input_dim: int):
    inp = Input(shape=(input_dim,))
    x = Dense(64, activation='relu')(inp)
    x = Dense(32, activation='relu')(x)
    x = Dense(16, activation='relu')(x)
    x = Dense(8, activation='relu')(x)
    x = Dense(16, activation='relu')(x)
    x = Dense(32, activation='relu')(x)
    x = Dense(64, activation='relu')(x)
    out = Dense(input_dim, activation='sigmoid')(x)
    return Model(inp, out)


def main() -> None:
    scaler = joblib.load(MODEL_DIR / 'scaler.pkl')
    input_dim = int(getattr(scaler, 'n_features_in_', 7))

    model = build_autoencoder(input_dim)
    model.load_weights(MODEL_DIR / 'autoencoder.h5')
    model.save(MODEL_DIR / 'autoencoder.keras')

    print({'saved': str(MODEL_DIR / 'autoencoder.keras'), 'input_dim': input_dim})


if __name__ == '__main__':
    main()
