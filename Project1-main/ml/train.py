from __future__ import annotations

import argparse
import glob
import json
import os
import warnings
from datetime import datetime
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler, StandardScaler
from tensorflow.keras.callbacks import EarlyStopping
from tensorflow.keras.layers import BatchNormalization, Dense, Dropout
from tensorflow.keras.models import Sequential

warnings.filterwarnings("ignore")


def _sanitize_array(arr: np.ndarray, name: str) -> np.ndarray:
    invalid = ~np.isfinite(arr)
    if invalid.any():
        print(
            f"[!] {name}: replacing {int(invalid.sum())} non-finite values with 0")
        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    return arr


def _load_csvs(csv_path: str | None, data_dir: str | None) -> list[str]:
    if csv_path:
        return [csv_path]
    if data_dir:
        return glob.glob(os.path.join(data_dir, "**", "*.csv"), recursive=True)
    return []


def _build_autoencoder(input_dim: int) -> Sequential:
    autoencoder = Sequential(
        [
            Dense(64, activation="relu", input_shape=(input_dim,)),
            BatchNormalization(),
            Dropout(0.1),
            Dense(32, activation="relu"),
            BatchNormalization(),
            Dense(24, activation="relu"),
            Dense(32, activation="relu"),
            BatchNormalization(),
            Dense(64, activation="relu"),
            Dense(input_dim, activation="sigmoid"),
        ]
    )
    autoencoder.compile(optimizer="adam", loss="mae")
    return autoencoder


def train_pipeline(csv_path: str | None, model_dir: str, data_dir: str | None) -> dict:
    print("=" * 60)
    print("HYBRID IDS TRAINING")
    print("=" * 60)

    csv_files = _load_csvs(csv_path, data_dir)
    print("\nTOTAL CSV FILES FOUND:", len(csv_files))
    for file in csv_files:
        print(file)

    if not csv_files:
        raise ValueError("No CSV files found. Provide --csv or --data-dir.")

    df_list = []
    for file in csv_files:
        temp_df = pd.read_csv(file)
        print("\nLoaded:", file)
        print("Shape:", temp_df.shape)
        df_list.append(temp_df)

    df = pd.concat(df_list, ignore_index=True)
    print("\nFINAL DATASET SHAPE:", df.shape)

    df.columns = df.columns.str.strip()

    features = [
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
    ]

    available_features = [f for f in features if f in df.columns]
    print("\nAVAILABLE FEATURES:\n")
    print(available_features)

    df = df[available_features + ["Label"]]
    df["Label"] = df["Label"].apply(
        lambda x: 0 if str(x).strip().upper() == "BENIGN" else 1
    )

    print("\nLABEL DISTRIBUTION:\n")
    print(df["Label"].value_counts())

    before = df.shape[0]
    df.drop_duplicates(inplace=True)
    after = df.shape[0]
    print("\nDUPLICATES REMOVED:", before - after)

    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    numeric_cols = df.select_dtypes(include=np.number).columns
    for col in numeric_cols:
        df[col].fillna(df[col].median(), inplace=True)

    print("\nMISSING VALUES:\n")
    print(df.isnull().sum())

    feature_cols = df.drop("Label", axis=1).columns
    lower = df[feature_cols].quantile(0.01)
    upper = df[feature_cols].quantile(0.99)
    df[feature_cols] = df[feature_cols].clip(lower=lower, upper=upper, axis=1)
    print("\nOUTLIER CLIPPING APPLIED")

    x = df.drop("Label", axis=1)
    y = df["Label"]
    print("\nFEATURE SHAPE:", x.shape)

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.20, stratify=y, random_state=42
    )
    x_train, x_val, y_train, y_val = train_test_split(
        x_train, y_train, test_size=0.20, stratify=y_train, random_state=42
    )

    print("\nTRAIN SHAPE:", x_train.shape)
    print("VALIDATION SHAPE:", x_val.shape)
    print("TEST SHAPE:", x_test.shape)

    x_train_normal = x_train[y_train == 0]
    x_val_normal = x_val[y_val == 0]
    print("\nNORMAL TRAIN SHAPE:")
    print(x_train_normal.shape)

    ae_scaler = MinMaxScaler()
    x_train_ae = ae_scaler.fit_transform(x_train_normal)
    x_val_ae = ae_scaler.transform(x_val_normal)
    x_test_ae = ae_scaler.transform(x_test)

    x_train_ae = _sanitize_array(x_train_ae, "x_train_ae")
    x_val_ae = _sanitize_array(x_val_ae, "x_val_ae")
    x_test_ae = _sanitize_array(x_test_ae, "x_test_ae")

    rf_scaler = StandardScaler()
    x_train_rf = rf_scaler.fit_transform(x_train)
    x_test_rf = rf_scaler.transform(x_test)

    x_train_rf = _sanitize_array(x_train_rf, "x_train_rf")
    x_test_rf = _sanitize_array(x_test_rf, "x_test_rf")

    autoencoder = _build_autoencoder(x_train_ae.shape[1])
    print("\nAUTOENCODER SUMMARY:\n")
    autoencoder.summary()

    early_stop = EarlyStopping(
        monitor="val_loss", patience=10, restore_best_weights=True)

    print("\nTRAINING AUTOENCODER...\n")
    history = autoencoder.fit(
        x_train_ae,
        x_train_ae,
        validation_data=(x_val_ae, x_val_ae),
        epochs=100,
        batch_size=256,
        callbacks=[early_stop],
        verbose=1,
    )

    model_path = Path(model_dir)
    if model_path.exists() and any(model_path.iterdir()):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        model_path = model_path.parent / f"{model_path.name}_{stamp}"
    model_path.mkdir(parents=True, exist_ok=True)

    plt.figure(figsize=(8, 5))
    plt.plot(history.history["loss"])
    plt.plot(history.history["val_loss"])
    plt.xlabel("Epoch")
    plt.ylabel("Loss")
    plt.title("Autoencoder Training Loss")
    plt.legend(["Train Loss", "Validation Loss"])
    plt.savefig(model_path / "loss_curve.png")
    plt.close()

    val_reconstruction = autoencoder.predict(x_val_ae)
    val_mse = np.mean(np.power(x_val_ae - val_reconstruction, 2), axis=1)
    if not np.isfinite(val_mse).all():
        val_mse = np.nan_to_num(val_mse, nan=0.0, posinf=0.0, neginf=0.0)
    threshold = float(np.percentile(val_mse, 85))
    print("\nAUTOENCODER THRESHOLD:")
    print(threshold)

    test_reconstruction = autoencoder.predict(x_test_ae)
    test_mse = np.mean(np.power(x_test_ae - test_reconstruction, 2), axis=1)
    if not np.isfinite(test_mse).all():
        test_mse = np.nan_to_num(test_mse, nan=0.0, posinf=0.0, neginf=0.0)
    ae_predictions = (test_mse > threshold).astype(int)

    print("\nTRAINING RANDOM FOREST...\n")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(x_train_rf, y_train)
    rf_predictions = rf_model.predict(x_test_rf)

    hybrid_predictions = []
    for i in range(len(ae_predictions)):
        if ae_predictions[i] == 1:
            hybrid_predictions.append(rf_predictions[i])
        else:
            hybrid_predictions.append(0)
    hybrid_predictions = np.array(hybrid_predictions)

    def evaluate_model(model_name, y_true, y_pred):
        print("\n" + "=" * 70)
        print(f"{model_name} RESULTS")
        print("=" * 70)
        accuracy = accuracy_score(y_true, y_pred)
        precision = precision_score(y_true, y_pred)
        recall = recall_score(y_true, y_pred)
        f1 = f1_score(y_true, y_pred)
        print(f"\nAccuracy  : {accuracy:.4f}")
        print(f"Precision : {precision:.4f}")
        print(f"Recall    : {recall:.4f}")
        print(f"F1 Score  : {f1:.4f}")
        print("\nCLASSIFICATION REPORT:\n")
        print(classification_report(y_true, y_pred))
        print("\nCONFUSION MATRIX:\n")
        print(confusion_matrix(y_true, y_pred))
        return accuracy, precision, recall, f1

    ae_acc, ae_prec, ae_rec, ae_f1 = evaluate_model(
        "AUTOENCODER", y_test, ae_predictions)
    rf_acc, rf_prec, rf_rec, rf_f1 = evaluate_model(
        "RANDOM FOREST", y_test, rf_predictions)
    acc, prec, rec, f1 = evaluate_model(
        "SEQUENTIAL HYBRID IDS", y_test, hybrid_predictions)

    # Compare AE/Hybrid behavior across multiple anomaly thresholds without retraining.
    sweep_percentiles = [95, 92, 90, 88, 85, 82, 80]
    sweep_rows = []
    for p in sweep_percentiles:
        thr = float(np.percentile(val_mse, p))
        ae_pred = (test_mse > thr).astype(int)
        hybrid_pred = np.where(ae_pred == 1, rf_predictions, 0)

        sweep_rows.append(
            {
                "percentile": p,
                "threshold": thr,
                "ae_recall": recall_score(y_test, ae_pred, zero_division=0),
                "ae_precision": precision_score(y_test, ae_pred, zero_division=0),
                "ae_f1": f1_score(y_test, ae_pred, zero_division=0),
                "hybrid_recall": recall_score(y_test, hybrid_pred, zero_division=0),
                "hybrid_precision": precision_score(y_test, hybrid_pred, zero_division=0),
                "hybrid_f1": f1_score(y_test, hybrid_pred, zero_division=0),
                "hybrid_accuracy": accuracy_score(y_test, hybrid_pred),
            }
        )

    sweep_df = pd.DataFrame(sweep_rows).sort_values(
        "percentile", ascending=False)
    print("\nTHRESHOLD SWEEP RESULTS:\n")
    print(sweep_df.to_string(index=False))

    if np.isfinite(test_mse).all():
        roc_auc = roc_auc_score(y_test, test_mse)
    else:
        roc_auc = 0.0
    print("\nROC AUC SCORE:")
    print(roc_auc)

    fpr, tpr, _ = roc_curve(y_test, test_mse)
    plt.figure(figsize=(7, 5))
    plt.plot(fpr, tpr)
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("ROC Curve - Autoencoder")
    plt.savefig(model_path / "roc_curve.png")
    plt.close()

    importance_df = pd.DataFrame(
        {"Feature": x.columns, "Importance": rf_model.feature_importances_}
    ).sort_values(by="Importance", ascending=False)
    print("\nFEATURE IMPORTANCE:\n")
    print(importance_df)

    plt.figure(figsize=(10, 6))
    plt.barh(importance_df["Feature"], importance_df["Importance"])
    plt.xlabel("Importance")
    plt.title("Random Forest Feature Importance")
    plt.gca().invert_yaxis()
    plt.savefig(model_path / "feature_importance.png")
    plt.close()

    autoencoder.save(model_path / "autoencoder.keras")
    joblib.dump(rf_model, model_path / "rf.pkl")
    joblib.dump(ae_scaler, model_path / "scaler.pkl")
    joblib.dump(rf_scaler, model_path / "rf_scaler.pkl")

    np.save(model_path / "ae_threshold.npy", np.array([threshold]))
    np.save(model_path / "threshold.npy", np.array([threshold]))
    np.save(model_path / "rf_threshold.npy", np.array([0.5]))

    # Save per-model metrics (Autoencoder, Random Forest, Hybrid)
    metrics_out = {
        "rows": int(len(x)),
        "test_rows": int(len(x_test)),
        "threshold": threshold,
        "ae": {
            "accuracy": float(ae_acc),
            "precision": float(ae_prec),
            "recall": float(ae_rec),
            "f1_score": float(ae_f1),
        },
        "rf": {
            "accuracy": float(rf_acc),
            "precision": float(rf_prec),
            "recall": float(rf_rec),
            "f1_score": float(rf_f1),
        },
        "hybrid": {
            "accuracy": float(acc),
            "precision": float(prec),
            "recall": float(rec),
            "f1_score": float(f1),
        },
        "auc": float(roc_auc),
        "last_trained": pd.Timestamp.now().isoformat(),
    }

    # Generate a comparison bar chart for AE / RF / Hybrid metrics
    try:
        labels = ["Accuracy", "Precision", "Recall", "F1"]
        ae_vals = [ae_acc, ae_prec, ae_rec, ae_f1]
        rf_vals = [rf_acc, rf_prec, rf_rec, rf_f1]
        hybrid_vals = [acc, prec, rec, f1]

        x_pos = np.arange(len(labels))
        width = 0.25

        plt.figure(figsize=(8, 5))
        plt.bar(x_pos - width, ae_vals, width,
                label="Autoencoder", color="#60a5fa")
        plt.bar(x_pos, rf_vals, width, label="Random Forest", color="#34d399")
        plt.bar(x_pos + width, hybrid_vals, width,
                label="Hybrid", color="#f97316")

        plt.xticks(x_pos, labels)
        plt.ylim(0, 1)
        plt.ylabel("Score")
        plt.title("Model Comparison: AE vs RF vs Hybrid")
        plt.legend()
        plt.grid(axis="y", linestyle="--", alpha=0.3)
        plt.tight_layout()
        plt.savefig(model_path / "model_metrics_comparison.png")
        plt.close()
    except Exception as e:
        print(f"[!] Could not generate model comparison plot: {e}")

    with open(model_path / "metrics.json", "w") as f:
        json.dump(metrics_out, f, indent=4)

    return metrics_out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train Vigilix IDS models")
    parser.add_argument("--csv", default=None,
                        help="Path to a CICIDS2017 CSV file")
    parser.add_argument("--data-dir", default=None,
                        help="Directory containing CSV files")
    parser.add_argument("--model-dir", default="models",
                        help="Directory to save trained models")
    args = parser.parse_args()

    metrics = train_pipeline(args.csv, args.model_dir, args.data_dir)
    print(metrics)
