"""Select the best XSentinel hierarchical model using VALIDATION only.

Evaluates four combinations:

    Stage1 RF  + Stage2 RF
    Stage1 RF  + Stage2 XGB
    Stage1 XGB + Stage2 RF
    Stage1 XGB + Stage2 XGB

Selection metric:
    Macro F1 across the final 9 classes.

IMPORTANT:
    test.parquet is NEVER opened here.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    classification_report,
)


ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"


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


def predict_pipeline(
    stage1,
    stage2,
    X: np.ndarray,
    stage2_id_to_class: dict[int, str],
) -> list[str]:

    # Stage 1:
    # 0 = Benign
    # 1 = Malicious
    stage1_pred = stage1.predict(X)

    final_labels = np.full(
        len(stage1_pred),
        "Benign",
        dtype=object,
    )

    malicious_indices = np.flatnonzero(
        stage1_pred == 1
    )

    if len(malicious_indices):

        stage2_pred = stage2.predict(
            X[malicious_indices]
        ).astype(int)

        attack_labels = []

        for pred_id in stage2_pred:

            if pred_id not in stage2_id_to_class:

                raise ValueError(
                    "Unknown Stage-2 prediction "
                    f"ID: {pred_id}"
                )

            attack_labels.append(
                stage2_id_to_class[
                    pred_id
                ]
            )

        final_labels[
            malicious_indices
        ] = attack_labels

    return final_labels.tolist()


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print(
        "Loading validation data..."
    )

    val_path = (
        PROC_DIR / "val.parquet"
    )

    if not val_path.exists():

        raise FileNotFoundError(
            "val.parquet not found."
        )

    val = pd.read_parquet(
        val_path
    )

    features = load_json(
        ART_DIR / "feature_list.json"
    )

    mapping = load_json(
        ART_DIR
        / "stage2_class_mapping.json"
    )

    stage2_id_to_class = {
        int(k): v
        for k, v
        in mapping[
            "stage2_id_to_class"
        ].items()
    }

    # --------------------------------------------------------
    # Safety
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

    missing = [
        c
        for c in features
        if c not in val.columns
    ]

    if missing:

        raise ValueError(
            f"Missing validation features: {missing}"
        )

    X_val = val[
        features
    ].to_numpy(
        dtype=np.float32
    )

    y_true = val[
        "class"
    ].tolist()

    print(
        f"Validation rows: {len(val):,}"
    )

    print(
        f"Features: {len(features)}"
    )

    # --------------------------------------------------------
    # Load models
    # --------------------------------------------------------

    print(
        "Loading trained models..."
    )

    stage1_rf = joblib.load(
        ART_DIR / "stage1_rf.joblib"
    )

    stage1_xgb = joblib.load(
        ART_DIR / "stage1_xgb.joblib"
    )

    stage2_rf = joblib.load(
        ART_DIR / "stage2_rf.joblib"
    )

    stage2_xgb = joblib.load(
        ART_DIR / "stage2_xgb.joblib"
    )

    combinations = [

        (
            "rf",
            "rf",
            stage1_rf,
            stage2_rf,
        ),

        (
            "rf",
            "xgb",
            stage1_rf,
            stage2_xgb,
        ),

        (
            "xgb",
            "rf",
            stage1_xgb,
            stage2_rf,
        ),

        (
            "xgb",
            "xgb",
            stage1_xgb,
            stage2_xgb,
        ),
    ]

    # Canonical class ordering
    class_mapping = load_json(
        ART_DIR / "class_mapping.json"
    )

    labels = sorted(
        class_mapping[
            "class_to_id"
        ],
        key=lambda c:
            class_mapping[
                "class_to_id"
            ][c],
    )

    print()
    print(
        "Canonical labels:"
    )

    for label in labels:
        print(
            f"  {label}"
        )

    # --------------------------------------------------------
    # Evaluate combinations
    # --------------------------------------------------------

    validation_metrics = {}

    best_name = None
    best_stage1 = None
    best_stage2 = None
    best_f1 = -1.0

    print()
    print(
        "===== PIPELINE COMPARISON ====="
    )

    for (
        s1_name,
        s2_name,
        stage1,
        stage2,
    ) in combinations:

        key = (
            f"stage1_{s1_name}"
            f"_stage2_{s2_name}"
        )

        print()
        print(
            f"Evaluating {key}..."
        )

        y_pred = predict_pipeline(
            stage1,
            stage2,
            X_val,
            stage2_id_to_class,
        )

        accuracy = accuracy_score(
            y_true,
            y_pred,
        )

        precision_macro = (
            precision_score(
                y_true,
                y_pred,
                labels=labels,
                average="macro",
                zero_division=0,
            )
        )

        recall_macro = (
            recall_score(
                y_true,
                y_pred,
                labels=labels,
                average="macro",
                zero_division=0,
            )
        )

        f1_macro = f1_score(
            y_true,
            y_pred,
            labels=labels,
            average="macro",
            zero_division=0,
        )

        f1_weighted = f1_score(
            y_true,
            y_pred,
            labels=labels,
            average="weighted",
            zero_division=0,
        )

        report = classification_report(
            y_true,
            y_pred,
            labels=labels,
            output_dict=True,
            zero_division=0,
        )

        validation_metrics[key] = {

            "accuracy":
                float(accuracy),

            "precision_macro":
                float(precision_macro),

            "recall_macro":
                float(recall_macro),

            "f1_macro":
                float(f1_macro),

            "f1_weighted":
                float(f1_weighted),

            "per_class":
                report,
        }

        print(
            f"Accuracy:        "
            f"{accuracy:.6f}"
        )

        print(
            f"Macro Precision: "
            f"{precision_macro:.6f}"
        )

        print(
            f"Macro Recall:    "
            f"{recall_macro:.6f}"
        )

        print(
            f"Macro F1:        "
            f"{f1_macro:.6f}"
        )

        print(
            f"Weighted F1:     "
            f"{f1_weighted:.6f}"
        )

        if f1_macro > best_f1:

            best_f1 = f1_macro

            best_name = key

            best_stage1 = s1_name

            best_stage2 = s2_name

    # --------------------------------------------------------
    # Save selected pipeline
    # --------------------------------------------------------

    selected = {

        "stage1":
            best_stage1,

        "stage2":
            best_stage2,

        "pipeline":
            best_name,

        "selection_split":
            "validation",

        "selection_metric":
            "macro_f1",

        "validation_f1_macro":
            float(best_f1),

        "test_used_for_selection":
            False,
    }

    (
        ART_DIR
        / "selected_model.json"
    ).write_text(
        json.dumps(
            selected,
            indent=2,
        )
    )

    metrics_path = (
        ART_DIR / "metrics.json"
    )

    metrics = {}

    if metrics_path.exists():

        try:
            metrics = json.loads(
                metrics_path.read_text()
            )
        except json.JSONDecodeError:
            metrics = {}

    metrics[
        "validation"
    ] = validation_metrics

    metrics[
        "selected"
    ] = selected

    metrics_path.write_text(
        json.dumps(
            metrics,
            indent=2,
        )
    )

    # --------------------------------------------------------
    # Final summary
    # --------------------------------------------------------

    print()
    print(
        "===== SELECTED PIPELINE ====="
    )

    print(
        json.dumps(
            selected,
            indent=2,
        )
    )

    print()
    print(
        "Saved -> "
        "artifacts/selected_model.json"
    )

    print(
        "Updated -> "
        "artifacts/metrics.json"
    )

    print()
    print(
        "IMPORTANT: test.parquet was "
        "not used during model selection."
    )


if __name__ == "__main__":
    main()