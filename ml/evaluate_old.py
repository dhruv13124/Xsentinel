"""Only script that scores test.parquet (run once for final report)."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, f1_score

ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"


def load_selected_models():
    sel = json.loads((ART_DIR / "selected_model.json").read_text())
    s1 = joblib.load(ART_DIR / f"stage1_{sel['stage1']}.joblib")
    s2 = joblib.load(ART_DIR / f"stage2_{sel['stage2']}.joblib")
    return s1, s2, sel


def predict(s1, s2, scaler, le_classes, X: np.ndarray) -> list[str]:
    Xs = scaler.transform(X)
    s1_pred = s1.predict(Xs)
    out = np.full(len(s1_pred), "BENIGN", dtype=object)
    malicious_idx = np.flatnonzero(s1_pred != 0)
    if len(malicious_idx):
        s2_pred = s2.predict(Xs[malicious_idx]).astype(int)
        classes = np.array(le_classes, dtype=object)
        out[malicious_idx] = classes[s2_pred]
    return out.tolist()


def main() -> None:
    test_path = PROC_DIR / "test.parquet"
    if not test_path.exists():
        raise FileNotFoundError("test.parquet missing — run preprocess.py")

    features = json.loads((ART_DIR / "feature_list.json").read_text())
    test = pd.read_parquet(test_path)
    y_true = test["label"].tolist()
    X = test[features].values

    s1, s2, sel = load_selected_models()
    scaler = joblib.load(ART_DIR / "scaler.joblib")
    le_classes = json.loads((ART_DIR / "label_encoder.json").read_text())["classes"]

    y_pred = predict(s1, s2, scaler, le_classes, X)

    test_metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "f1_macro": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "report": classification_report(y_true, y_pred, zero_division=0, output_dict=True),
        "selected_model": sel,
        "n_test": len(y_true),
    }

    metrics_path = ART_DIR / "metrics.json"
    metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
    if "test" in metrics:
        print("WARNING: test metrics already present — overwriting for re-run.")
    metrics["test"] = test_metrics
    metrics_path.write_text(json.dumps(metrics, indent=2))

    # Predictions for backend replay (no feature leakage in API — uses meta + stored preds)
    preds = test[["flow_uid", "label"]].copy()
    preds["predicted_label"] = y_pred
    preds.to_parquet(PROC_DIR / "test_predictions.parquet", index=False)

    print("Test F1 macro:", test_metrics["f1_macro"])
    print("Wrote metrics.json test section and test_predictions.parquet")


if __name__ == "__main__":
    main()
