"""SHAP global summary using background_sample (train-only, pre-balancing)."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"


def main() -> None:
    features = json.loads((ART_DIR / "feature_list.json").read_text())
    bg = pd.read_parquet(PROC_DIR / "background_sample.parquet")
    sel = json.loads((ART_DIR / "selected_model.json").read_text())
    stage1 = joblib.load(ART_DIR / f"stage1_{sel['stage1']}.joblib")
    scaler = joblib.load(ART_DIR / "scaler.joblib")

    X_bg = scaler.transform(bg[features].values)
    sample = X_bg[: min(200, len(X_bg))]

    shap_global: dict = {"features": features, "mean_abs_shap": {}}

    try:
        import shap

        explainer = shap.TreeExplainer(stage1)
        sv = explainer.shap_values(sample)
        if isinstance(sv, list):
            sv = sv[1] if len(sv) > 1 else sv[0]
        mean_abs = np.abs(sv).mean(axis=0)
        shap_global["mean_abs_shap"] = {f: float(v) for f, v in zip(features, mean_abs)}
        shap_global["method"] = "shap_tree_stage1"
    except Exception as e:
        shap_global["method"] = "fallback_correlation"
        shap_global["error"] = str(e)
        y = np.ones(len(sample))  # malicious proxy
        for i, f in enumerate(features):
            col = sample[:, i]
            shap_global["mean_abs_shap"][f] = float(abs(np.corrcoef(col, y)[0, 1]))

    (ART_DIR / "shap_global.json").write_text(json.dumps(shap_global, indent=2))
    print("Wrote artifacts/shap_global.json")


if __name__ == "__main__":
    main()
