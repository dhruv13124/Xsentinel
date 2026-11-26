"""Validation comparison -> selected_model.json"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"


def predict_pipeline(stage1, stage2, scaler, le, features, X: np.ndarray, stage1_name: str):
    Xs = scaler.transform(X)
    s1 = stage1.predict(Xs)
    labels = np.full(len(s1), "BENIGN", dtype=object)
    malicious_idx = np.flatnonzero(s1 != 0)
    if len(malicious_idx):
        pred_idx = stage2.predict(Xs[malicious_idx]).astype(int)
        labels[malicious_idx] = le.classes_[pred_idx]
    return labels.tolist()


def main() -> None:
    features = json.loads((ART_DIR / "feature_list.json").read_text())
    val = pd.read_parquet(PROC_DIR / "val.parquet")
    X = val[features].values
    y_true = val["label"].tolist()

    scaler = joblib.load(ART_DIR / "scaler.joblib")
    le_data = json.loads((ART_DIR / "label_encoder.json").read_text())
    le_classes = le_data["classes"]

    class _LE:
        classes_ = np.array(le_classes)

    le = _LE()

    combos = [
        ("rf", "rf", joblib.load(ART_DIR / "stage1_rf.joblib"), joblib.load(ART_DIR / "stage2_rf.joblib")),
        ("xgb", "xgb", joblib.load(ART_DIR / "stage1_xgb.joblib"), joblib.load(ART_DIR / "stage2_xgb.joblib")),
        ("rf", "xgb", joblib.load(ART_DIR / "stage1_rf.joblib"), joblib.load(ART_DIR / "stage2_xgb.joblib")),
        ("xgb", "rf", joblib.load(ART_DIR / "stage1_xgb.joblib"), joblib.load(ART_DIR / "stage2_rf.joblib")),
    ]

    best = None
    best_score = -1.0
    validation_metrics = {}

    for s1_name, s2_name, m1, m2 in combos:
        y_pred = predict_pipeline(m1, m2, scaler, le, features, X, s1_name)
        f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
        key = f"stage1_{s1_name}_stage2_{s2_name}"
        validation_metrics[key] = {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision_macro": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
            "recall_macro": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
            "f1_macro": float(f1),
        }
        if f1 > best_score:
            best_score = f1
            best = {"stage1": s1_name, "stage2": s2_name, "f1_macro": float(f1)}

    selected = {
        "stage1": best["stage1"],
        "stage2": best["stage2"],
        "selection_metric": "f1_macro",
        "validation_f1_macro": best["f1_macro"],
    }
    (ART_DIR / "selected_model.json").write_text(json.dumps(selected, indent=2))

    metrics_path = ART_DIR / "metrics.json"
    metrics = {}
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text())
    metrics["validation"] = validation_metrics
    metrics["selected"] = selected
    metrics_path.write_text(json.dumps(metrics, indent=2))

    print("Selected:", json.dumps(selected, indent=2))


if __name__ == "__main__":
    main()
