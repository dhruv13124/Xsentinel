"""Local SHAP + LIME explanations for XSentinel.

Generates an explanation for one network flow using the
already-selected hierarchical Stage-1 + Stage-2 pipeline.

No model training or tuning occurs here.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap

from lime.lime_tabular import LimeTabularExplainer


ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"

RANDOM_STATE = 42
NUM_FEATURES = 10
NUM_SAMPLES = 2000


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


def normalize_shap(
    values,
    n_features: int,
    class_index: int,
) -> np.ndarray:
    """Return one SHAP vector with shape (n_features,)."""

    if isinstance(values, list):

        arr = np.asarray(
            values[class_index]
        )

        return arr[0]

    arr = np.asarray(values)

    # samples x features
    if arr.ndim == 2:
        return arr[0]

    # samples x features x classes
    if (
        arr.ndim == 3
        and arr.shape[1] == n_features
    ):
        return arr[0, :, class_index]

    # classes x samples x features
    if (
        arr.ndim == 3
        and arr.shape[2] == n_features
    ):
        return arr[class_index, 0, :]

    raise ValueError(
        f"Unexpected SHAP shape: {arr.shape}"
    )


def top_shap_features(
    shap_vector: np.ndarray,
    feature_values: np.ndarray,
    features: list[str],
    n: int = 10,
):

    rows = []

    for feature, value, shap_value in zip(
        features,
        feature_values,
        shap_vector,
    ):

        rows.append({
            "feature": feature,
            "value": float(value),
            "shap_value": float(shap_value),
            "abs_shap": float(abs(shap_value)),
            "direction": (
                "supports_prediction"
                if shap_value > 0
                else "opposes_prediction"
                if shap_value < 0
                else "neutral"
            ),
        })

    rows.sort(
        key=lambda x: x["abs_shap"],
        reverse=True,
    )

    return rows[:n]


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print(
        "===== XSENTINEL LOCAL EXPLANATION ====="
    )

    # --------------------------------------------------------
    # Load configuration
    # --------------------------------------------------------

    features = load_json(
        ART_DIR / "feature_list.json"
    )

    selected = load_json(
        ART_DIR / "selected_model.json"
    )

    stage2_mapping = load_json(
        ART_DIR / "stage2_class_mapping.json"
    )

    stage2_id_to_class = {
        int(k): v
        for k, v
        in stage2_mapping[
            "stage2_id_to_class"
        ].items()
    }

    attack_classes = [
        stage2_id_to_class[i]
        for i in sorted(stage2_id_to_class)
    ]

    # --------------------------------------------------------
    # Load models
    # --------------------------------------------------------

    stage1 = joblib.load(
        ART_DIR
        / f"stage1_{selected['stage1']}.joblib"
    )

    stage2 = joblib.load(
        ART_DIR
        / f"stage2_{selected['stage2']}.joblib"
    )

    # --------------------------------------------------------
    # Load train-only background
    # --------------------------------------------------------

    bg = pd.read_parquet(
        PROC_DIR
        / "background_sample.parquet"
    )

    X_background = bg[
        features
    ].to_numpy(
        dtype=np.float32
    )

    # --------------------------------------------------------
    # Select a flow for demonstration
    #
    # We use a training-background flow rather than test data.
    # Prefer a malicious example so both stages can be shown.
    # --------------------------------------------------------

    if "is_malicious" in bg.columns:

        malicious_rows = bg[
            bg["is_malicious"] == 1
        ]

    elif "class" in bg.columns:

        malicious_rows = bg[
            bg["class"] != "Benign"
        ]

    else:

        malicious_rows = pd.DataFrame()

    if len(malicious_rows):

        row = malicious_rows.iloc[0]

    else:

        row = bg.iloc[0]

    X_one = row[
        features
    ].to_numpy(
        dtype=np.float32
    )

    X_one_2d = X_one.reshape(
        1,
        -1,
    )

    flow_uid = (
        int(row["flow_uid"])
        if "flow_uid" in row
        else None
    )

    true_class = (
        str(row["class"])
        if "class" in row
        else None
    )

    print()
    print(
        f"Flow UID: {flow_uid}"
    )

    print(
        f"Known class: {true_class}"
    )

    # ========================================================
    # Stage 1 prediction
    # ========================================================

    stage1_pred = int(
        stage1.predict(
            X_one_2d
        )[0]
    )

    stage1_probs = (
        stage1.predict_proba(
            X_one_2d
        )[0]
    )

    malicious_probability = float(
        stage1_probs[1]
    )

    print()
    print(
        "Stage 1 prediction:",
        (
            "Malicious"
            if stage1_pred == 1
            else "Benign"
        ),
    )

    print(
        "Malicious probability:",
        f"{malicious_probability:.4f}",
    )

    # --------------------------------------------------------
    # Stage 1 SHAP
    # --------------------------------------------------------

    s1_explainer = (
        shap.TreeExplainer(stage1)
    )

    s1_raw = (
        s1_explainer.shap_values(
            X_one_2d
        )
    )

    s1_shap = normalize_shap(
        s1_raw,
        len(features),
        class_index=1,
    )

    s1_top_shap = top_shap_features(
        s1_shap,
        X_one,
        features,
        NUM_FEATURES,
    )

    # --------------------------------------------------------
    # Stage 1 LIME
    # --------------------------------------------------------

    lime_stage1 = LimeTabularExplainer(
        X_background,
        feature_names=features,
        class_names=[
            "Benign",
            "Malicious",
        ],
        mode="classification",
        discretize_continuous=True,
        random_state=RANDOM_STATE,
    )

    lime_s1_exp = (
        lime_stage1.explain_instance(
            X_one,
            stage1.predict_proba,
            labels=(stage1_pred,),
            num_features=NUM_FEATURES,
            num_samples=NUM_SAMPLES,
        )
    )

    lime_s1 = [
        {
            "condition": condition,
            "weight": float(weight),
        }
        for condition, weight
        in lime_s1_exp.as_list(
            label=stage1_pred
        )
    ]

    # ========================================================
    # Stage 2
    # ========================================================

    predicted_class = "Benign"

    stage2_probability = None
    s2_top_shap = []
    lime_s2 = []

    if stage1_pred == 1:

        stage2_pred = int(
            stage2.predict(
                X_one_2d
            )[0]
        )

        predicted_class = (
            stage2_id_to_class[
                stage2_pred
            ]
        )

        stage2_probs = (
            stage2.predict_proba(
                X_one_2d
            )[0]
        )

        stage2_probability = float(
            stage2_probs[
                stage2_pred
            ]
        )

        print()
        print(
            "Stage 2 prediction:",
            predicted_class,
        )

        print(
            "Attack probability:",
            f"{stage2_probability:.4f}",
        )

        # ----------------------------------------------------
        # Stage 2 SHAP
        # ----------------------------------------------------

        s2_explainer = (
            shap.TreeExplainer(stage2)
        )

        s2_raw = (
            s2_explainer.shap_values(
                X_one_2d
            )
        )

        s2_shap = normalize_shap(
            s2_raw,
            len(features),
            class_index=stage2_pred,
        )

        s2_top_shap = (
            top_shap_features(
                s2_shap,
                X_one,
                features,
                NUM_FEATURES,
            )
        )

        # ----------------------------------------------------
        # Stage 2 LIME
        # ----------------------------------------------------

        if "is_malicious" in bg.columns:

            bg_attack = bg[
                bg["is_malicious"] == 1
            ]

        elif "class" in bg.columns:

            bg_attack = bg[
                bg["class"] != "Benign"
            ]

        else:

            bg_attack = bg

        X_attack_background = (
            bg_attack[
                features
            ].to_numpy(
                dtype=np.float32
            )
        )

        lime_stage2 = (
            LimeTabularExplainer(
                X_attack_background,
                feature_names=features,
                class_names=attack_classes,
                mode="classification",
                discretize_continuous=True,
                random_state=RANDOM_STATE,
            )
        )

        lime_s2_exp = (
            lime_stage2.explain_instance(
                X_one,
                stage2.predict_proba,
                labels=(stage2_pred,),
                num_features=NUM_FEATURES,
                num_samples=NUM_SAMPLES,
            )
        )

        lime_s2 = [
            {
                "condition": condition,
                "weight": float(weight),
            }
            for condition, weight
            in lime_s2_exp.as_list(
                label=stage2_pred
            )
        ]

    # ========================================================
    # Save JSON
    # ========================================================

    output = {

        "flow_uid":
            flow_uid,

        "known_class":
            true_class,

        "predicted_class":
            predicted_class,

        "stage1": {

            "prediction":
                (
                    "Malicious"
                    if stage1_pred == 1
                    else "Benign"
                ),

            "malicious_probability":
                malicious_probability,

            "shap":
                s1_top_shap,

            "lime":
                lime_s1,
        },

        "stage2": {

            "prediction":
                (
                    predicted_class
                    if stage1_pred == 1
                    else None
                ),

            "probability":
                stage2_probability,

            "shap":
                s2_top_shap,

            "lime":
                lime_s2,
        },
    }

    output_path = (
        ART_DIR
        / "local_explanation.json"
    )

    output_path.write_text(
        json.dumps(
            output,
            indent=2,
        )
    )

    # ========================================================
    # Console output
    # ========================================================

    print()
    print(
        "===== FINAL PREDICTION ====="
    )

    print(
        f"Predicted class: "
        f"{predicted_class}"
    )

    print()
    print(
        "===== STAGE-1 SHAP ====="
    )

    for item in s1_top_shap:

        print(
            f"{item['feature']:30s} "
            f"SHAP={item['shap_value']:+.6f}"
        )

    print()
    print(
        "===== STAGE-1 LIME ====="
    )

    for item in lime_s1:

        print(
            f"{item['condition']:45s} "
            f"{item['weight']:+.6f}"
        )

    if stage1_pred == 1:

        print()
        print(
            "===== STAGE-2 SHAP ====="
        )

        for item in s2_top_shap:

            print(
                f"{item['feature']:30s} "
                f"SHAP="
                f"{item['shap_value']:+.6f}"
            )

        print()
        print(
            "===== STAGE-2 LIME ====="
        )

        for item in lime_s2:

            print(
                f"{item['condition']:45s} "
                f"{item['weight']:+.6f}"
            )

    print()
    print(
        "Saved -> "
        "artifacts/local_explanation.json"
    )

    print()
    print(
        "Local SHAP + LIME "
        "explanation complete."
    )


if __name__ == "__main__":
    main()