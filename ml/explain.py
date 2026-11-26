"""Generate SHAP explanations for the selected XSentinel pipeline.

Uses ONLY the train-derived background sample.

Stage 1:
    Explain Benign vs Malicious decisions.

Stage 2:
    Explain attack-family classification.

IMPORTANT:
- No model training occurs here.
- No test data is used.
- No scaler is applied because the selected tree models were
  trained on the raw selected features.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"

RANDOM_STATE = 42
MAX_BACKGROUND = 500
MAX_EXPLAIN = 200


# ------------------------------------------------------------
# Helpers
# ------------------------------------------------------------

def load_json(path: Path):

    if not path.exists():
        raise FileNotFoundError(
            f"Required artifact not found: {path}"
        )

    return json.loads(
        path.read_text()
    )


def normalize_shap_values(
    values,
    n_samples: int,
    n_features: int,
    class_index: int | None = None,
) -> np.ndarray:
    """
    Convert different SHAP output formats into:

        (n_samples, n_features)

    Handles:
      - list[class] of arrays
      - (samples, features)
      - (samples, features, classes)
      - (classes, samples, features)
    """

    # Older SHAP versions
    if isinstance(values, list):

        if class_index is None:
            class_index = 0

        arr = np.asarray(
            values[class_index]
        )

        return arr

    arr = np.asarray(values)

    # Normal 2-D output
    if arr.ndim == 2:

        return arr

    if arr.ndim != 3:

        raise ValueError(
            "Unexpected SHAP shape: "
            f"{arr.shape}"
        )

    # Newer SHAP:
    # samples x features x classes
    if (
        arr.shape[0] == n_samples
        and arr.shape[1] == n_features
    ):

        if class_index is None:
            class_index = 0

        return arr[:, :, class_index]

    # Alternative:
    # classes x samples x features
    if (
        arr.shape[1] == n_samples
        and arr.shape[2] == n_features
    ):

        if class_index is None:
            class_index = 0

        return arr[class_index]

    raise ValueError(
        "Could not interpret SHAP "
        f"array shape {arr.shape}"
    )


def mean_abs_feature_importance(
    shap_values: np.ndarray,
    features: list[str],
) -> dict[str, float]:

    if shap_values.ndim != 2:

        raise ValueError(
            "Expected 2-D SHAP matrix, "
            f"got {shap_values.shape}"
        )

    mean_abs = (
        np.abs(shap_values)
        .mean(axis=0)
    )

    if len(mean_abs) != len(features):

        raise ValueError(
            "SHAP feature count does not "
            "match feature_list.json"
        )

    result = {
        feature: float(value)
        for feature, value
        in zip(features, mean_abs)
    }

    # Highest importance first
    return dict(
        sorted(
            result.items(),
            key=lambda item: item[1],
            reverse=True,
        )
    )


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print(
        "===== XSENTINEL SHAP EXPLANATION ====="
    )

    try:
        import shap
    except ImportError as exc:

        raise RuntimeError(
            "SHAP is not installed.\n"
            "Install it using:\n"
            "python3 -m pip install shap"
        ) from exc

    # --------------------------------------------------------
    # Load artifacts
    # --------------------------------------------------------

    features = load_json(
        ART_DIR / "feature_list.json"
    )

    selected = load_json(
        ART_DIR / "selected_model.json"
    )

    stage2_mapping = load_json(
        ART_DIR
        / "stage2_class_mapping.json"
    )

    stage2_id_to_class = {
        int(k): v
        for k, v
        in stage2_mapping[
            "stage2_id_to_class"
        ].items()
    }

    # --------------------------------------------------------
    # Leakage safety
    # --------------------------------------------------------

    forbidden = {
        "flow_uid",
        "class",
        "class_id",
        "is_malicious",
        "Flow ID",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Destination Port",
        "Timestamp",
        "Label",
    }

    bad = set(features) & forbidden

    if bad:

        raise ValueError(
            "Forbidden leakage columns "
            f"in feature list: {sorted(bad)}"
        )

    # --------------------------------------------------------
    # Load train-only background
    # --------------------------------------------------------

    bg_path = (
        PROC_DIR
        / "background_sample.parquet"
    )

    if not bg_path.exists():

        raise FileNotFoundError(
            "background_sample.parquet "
            "not found."
        )

    bg = pd.read_parquet(
        bg_path
    )

    missing = [
        f
        for f in features
        if f not in bg.columns
    ]

    if missing:

        raise ValueError(
            f"Missing features: {missing}"
        )

    print(
        f"Background rows available: "
        f"{len(bg):,}"
    )

    # Deterministic subset
    if len(bg) > MAX_BACKGROUND:

        bg_sample = bg.sample(
            n=MAX_BACKGROUND,
            random_state=RANDOM_STATE,
        )

    else:

        bg_sample = bg.copy()

    X_bg = bg_sample[
        features
    ].to_numpy(
        dtype=np.float32
    )

    X_explain = X_bg[
        :min(
            MAX_EXPLAIN,
            len(X_bg),
        )
    ]

    print(
        f"Rows used for explanation: "
        f"{len(X_explain):,}"
    )

    print(
        f"Features: {len(features)}"
    )

    # --------------------------------------------------------
    # Load selected models
    # --------------------------------------------------------

    stage1 = joblib.load(
        ART_DIR
        / f"stage1_{selected['stage1']}.joblib"
    )

    stage2 = joblib.load(
        ART_DIR
        / f"stage2_{selected['stage2']}.joblib"
    )

    print()
    print(
        "Selected pipeline:"
    )

    print(
        f"  Stage 1: "
        f"{selected['stage1']}"
    )

    print(
        f"  Stage 2: "
        f"{selected['stage2']}"
    )

    # ========================================================
    # STAGE 1 SHAP
    # ========================================================

    print()
    print(
        "Computing Stage-1 SHAP values..."
    )

    stage1_explainer = (
        shap.TreeExplainer(stage1)
    )

    stage1_raw = (
        stage1_explainer.shap_values(
            X_explain
        )
    )

    # Explain class 1 = malicious
    stage1_sv = normalize_shap_values(
        stage1_raw,
        len(X_explain),
        len(features),
        class_index=1,
    )

    stage1_importance = (
        mean_abs_feature_importance(
            stage1_sv,
            features,
        )
    )

    # ========================================================
    # STAGE 2 SHAP
    # ========================================================

    print(
        "Computing Stage-2 SHAP values..."
    )

    # Stage 2 should be explained using malicious
    # train-background examples when possible.

    if "is_malicious" in bg_sample.columns:

        malicious_bg = bg_sample[
            bg_sample[
                "is_malicious"
            ] == 1
        ]

    elif "class" in bg_sample.columns:

        malicious_bg = bg_sample[
            bg_sample[
                "class"
            ] != "Benign"
        ]

    else:

        malicious_bg = pd.DataFrame()

    if len(malicious_bg) == 0:

        print(
            "WARNING: background sample "
            "contains no malicious labels."
        )

        print(
            "Using general background "
            "for Stage 2."
        )

        X_stage2 = X_explain

    else:

        X_stage2 = malicious_bg[
            features
        ].to_numpy(
            dtype=np.float32
        )

        X_stage2 = X_stage2[
            :min(
                MAX_EXPLAIN,
                len(X_stage2),
            )
        ]

    print(
        f"Stage-2 explanation rows: "
        f"{len(X_stage2):,}"
    )

    stage2_explainer = (
        shap.TreeExplainer(stage2)
    )

    stage2_raw = (
        stage2_explainer.shap_values(
            X_stage2
        )
    )

    stage2_per_class = {}

    for class_id, class_name in sorted(
        stage2_id_to_class.items()
    ):

        sv = normalize_shap_values(
            stage2_raw,
            len(X_stage2),
            len(features),
            class_index=class_id,
        )

        stage2_per_class[
            class_name
        ] = (
            mean_abs_feature_importance(
                sv,
                features,
            )
        )

    # ========================================================
    # Save global explanation
    # ========================================================

    shap_global = {

        "method":
            "TreeSHAP",

        "selected_pipeline":
            selected["pipeline"],

        "background_source":
            "train_only_background_sample",

        "scaled":
            False,

        "n_features":
            len(features),

        "features":
            features,

        "stage1": {

            "task":
                "Benign vs Malicious",

            "explained_class":
                "Malicious",

            "n_explained":
                len(X_explain),

            "mean_abs_shap":
                stage1_importance,
        },

        "stage2": {

            "task":
                "Attack family classification",

            "n_explained":
                len(X_stage2),

            "mean_abs_shap_by_class":
                stage2_per_class,
        },
    }

    output_path = (
        ART_DIR
        / "shap_global.json"
    )

    output_path.write_text(
        json.dumps(
            shap_global,
            indent=2,
        )
    )

    # ========================================================
    # Console summary
    # ========================================================

    print()
    print(
        "===== STAGE-1 TOP FEATURES ====="
    )

    for rank, (
        feature,
        importance,
    ) in enumerate(
        list(
            stage1_importance.items()
        )[:10],
        start=1,
    ):

        print(
            f"{rank:2d}. "
            f"{feature:30s} "
            f"{importance:.6f}"
        )

    print()

    print(
        "===== STAGE-2 TOP FEATURES "
        "BY ATTACK CLASS ====="
    )

    for (
        class_name,
        importances,
    ) in stage2_per_class.items():

        print()
        print(
            f"{class_name}:"
        )

        for rank, (
            feature,
            importance,
        ) in enumerate(
            list(
                importances.items()
            )[:5],
            start=1,
        ):

            print(
                f"  {rank}. "
                f"{feature:28s} "
                f"{importance:.6f}"
            )

    print()
    print(
        "Saved -> "
        "artifacts/shap_global.json"
    )

    print()
    print(
        "SHAP explanation complete."
    )


if __name__ == "__main__":
    main()