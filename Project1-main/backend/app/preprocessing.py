from __future__ import annotations

from typing import Tuple, Optional

import pandas as pd

REQUIRED_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Packet Length Mean",
    "Packet Length Std",
    "Average Packet Size",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "Idle Mean",
    "Active Mean",
    "Destination Port",
    "Label",
]


def validate_dataset(df: pd.DataFrame) -> None:
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    if df.dropna(how="all").empty:
        raise ValueError("Dataset contains only null rows")


def preprocess_dataset(df: pd.DataFrame) -> Tuple[pd.DataFrame, Optional[object]]:
    validate_dataset(df)

    data = df[REQUIRED_COLUMNS].copy()
    data = data.drop_duplicates()

    label_map = {
        "BENIGN": 0,
        "ATTACK": 1,
        0: 0,
        1: 1,
    }
    data["Label"] = data["Label"].map(label_map).fillna(data["Label"])
    data["Label"] = pd.to_numeric(
        data["Label"], errors="coerce").fillna(0).astype(int)

    numeric_cols = [c for c in REQUIRED_COLUMNS if c != "Label"]
    data[numeric_cols] = data[numeric_cols].apply(
        pd.to_numeric, errors="coerce")
    data[numeric_cols] = data[numeric_cols].fillna(
        data[numeric_cols].mean(numeric_only=True))
    data = data.dropna()

    return data, None
