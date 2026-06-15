#!/usr/bin/env python3
"""Prepare CICIDS2017 CSV for the Vigilix training pipeline.

This script attempts to map common CICIDS2017 column names to the
`REQUIRED_COLUMNS` used by the training code and saves a cleaned CSV.

Usage:
    python ml/prepare_cicids.py --input raw.csv --output ml/models/latest_clean.csv

If `--output` is omitted, defaults to `ml/models/latest_clean.csv`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
import re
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

# Helper: normalize a column name to a compact alpha-only form for fuzzy matching


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


# Common name variants for required fields (normalized keys)
TARGET_NORMALS = {col: _norm(col) for col in REQUIRED_COLUMNS}

# Build a set of candidate normalized names to original column map


def find_column_for(target_norm: str, columns_norm_map: dict[str, str]) -> str | None:
    # Exact match first
    if target_norm in columns_norm_map:
        return columns_norm_map[target_norm]

    # Substring match (target inside candidate)
    for cand_norm, orig in columns_norm_map.items():
        if target_norm in cand_norm:
            return orig

    # Reverse substring (candidate inside target)
    for cand_norm, orig in columns_norm_map.items():
        if cand_norm in target_norm:
            return orig

    # Fallback: for numeric fields look for tokens
    shortcuts = {
        "flowduration": ["duration", "flowduration", "flowdur"],
        "totalfwdpackets": ["fwd", "forward", "forwardpackets", "totfwd", "totfwdpkts", "totalfwd"],
        "totalbackwardpackets": ["bwd", "backward", "backwardpackets", "totbwd", "totbwdpkts", "totalbwd"],
        "flowbytess": ["bytes", "flowspeed", "flowbytess", "flowbytes"],
        "flowpacketss": ["packets", "flowpackets", "flowpacketss"],
        "fwdpacketlengthmean": ["fwdpacketlengthmean", "fwdpktlenmean", "fwdpktlenavg"],
        "bwdpacketlengthmean": ["bwdpacketlengthmean", "bwdpktlenmean", "bwdpktlenavg"],
        "packetlengthmean": ["packetlengthmean", "pktlenmean", "pktlenavg"],
        "packetlengthstd": ["packetlengthstd", "pktlenstd"],
        "averagepacketsize": ["averagepacketsize", "avgpktsize"],
        "flowiatmean": ["flowiatmean", "flowiatavg"],
        "flowiatstd": ["flowiatstd"],
        "fwdiatmean": ["fwdiatmean", "fwdiatavg"],
        "bwdiatmean": ["bwdiatmean", "bwdiatavg"],
        "synflagcount": ["synflagcount", "syncnt"],
        "ackflagcount": ["ackflagcount", "ackcnt"],
        "pshflagcount": ["pshflagcount", "pshcnt"],
        "idlemean": ["idlemean", "idleavg"],
        "activemean": ["activemean", "activeavg"],
        "destinationport": ["destinationport", "dstport", "dport", "dst"],
        "label": ["label", "attacks", "class", "flowlabel"],
    }
    for key, tokens in shortcuts.items():
        if key == target_norm:
            for cand_norm, orig in columns_norm_map.items():
                for t in tokens:
                    if t in cand_norm:
                        return orig
    return None


def prepare_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    # Build normalized map
    columns_norm_map: dict[str, str] = {}
    for c in df.columns:
        columns_norm_map[_norm(c)] = c

    mapping: dict[str, str] = {}
    missing = []
    for col in REQUIRED_COLUMNS:
        tgt = TARGET_NORMALS[col]
        found = find_column_for(tgt, columns_norm_map)
        if found is None:
            missing.append(col)
        else:
            mapping[col] = found

    if missing:
        raise ValueError(
            f"Could not find required columns in input CSV. Missing: {missing}\nAvailable columns: {list(df.columns)[:20]}...")

    cols_to_select = [mapping[c] for c in REQUIRED_COLUMNS]
    out = df[cols_to_select].copy()
    out.columns = REQUIRED_COLUMNS

    # Normalize Label to BENIGN/ATTACK (many CICIDS files use names)
    out["Label"] = out["Label"].astype(str)
    out["Label"] = out["Label"].str.upper().replace(
        {"BENIGN": "BENIGN", "ATTACK": "ATTACK"})
    # Some datasets have multiple attack names; convert anything not BENIGN to ATTACK
    out.loc[~out["Label"].isin(["BENIGN", "ATTACK"]), "Label"] = out.loc[~out["Label"].isin(
        ["BENIGN", "ATTACK"]), "Label"].apply(lambda v: "ATTACK" if v.strip() != "" and v.upper() != "BENIGN" else "BENIGN")

    # Ensure numeric columns are numeric and fill missing with column mean
    numeric_cols = [c for c in REQUIRED_COLUMNS if c != "Label"]
    out[numeric_cols] = out[numeric_cols].apply(pd.to_numeric, errors="coerce")
    # If a numeric column is entirely NaN, raise
    for nc in numeric_cols:
        if out[nc].dropna().empty:
            raise ValueError(
                f"Column {nc} contains no numeric data after coercion.")
    out[numeric_cols] = out[numeric_cols].fillna(
        out[numeric_cols].mean(numeric_only=True))

    # Drop duplicate rows
    out = out.drop_duplicates()

    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Prepare CICIDS2017 CSV for Vigilix training")
    p.add_argument("--input", "-i", required=True,
                   help="Path to raw CICIDS CSV")
    p.add_argument("--output", "-o", default="ml/models/latest_clean.csv",
                   help="Path to write cleaned CSV")
    args = p.parse_args(argv)

    inp = Path(args.input)
    outp = Path(args.output)

    if not inp.exists():
        print(f"Input file does not exist: {inp}")
        return 2

    df = pd.read_csv(inp)
    try:
        cleaned = prepare_dataframe(df)
    except Exception as exc:
        print(f"Failed to prepare dataset: {exc}")
        return 3

    outp.parent.mkdir(parents=True, exist_ok=True)
    cleaned.to_csv(outp, index=False)
    print(f"Cleaned dataset written to: {outp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
