"""Final sealed-test evaluation for XSentinel.

This is the ONLY script that opens test.parquet for model scoring.

IMPORTANT:
- Models have already been trained.
- Model combination has already been selected using validation.
- No model fitting occurs here.
- No feature selection occurs here.
- No hyperparameter tuning occurs here.
- Test results must NOT be used to change/select the model.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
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


def load_selected_models():

    selected = load_json(
        ART_DIR / "selected_model.json"
    )

    stage1_name = selected["stage1"]
    stage2_name = selected["stage2"]

    stage1_path = (
        ART_DIR
        / f"stage1_{stage1_name}.joblib"
    )

    stage2_path = (
        ART_DIR
        / f"stage2_{stage2_name}.joblib"
    )

    if not stage1_path.exists():
        raise FileNotFoundError(stage1_path)

    if not stage2_path.exists():
        raise FileNotFoundError(stage2_path)

    stage1 = joblib.load(stage1_path)
    stage2 = joblib.load(stage2_path)

    return (
        stage1,
        stage2,
        selected,
    )


def predict_pipeline(
    stage1,
    stage2,
    X: np.ndarray,
    stage2_id_to_class: dict[int, str],
):

    # --------------------------------------------------------
    # Stage 1
    # 0 = Benign
    # 1 = Malicious
    # --------------------------------------------------------

    stage1_pred = (
        stage1.predict(X)
        .astype(int)
    )

    final_labels = np.full(
        len(stage1_pred),
        "Benign",
        dtype=object,
    )

    malicious_indices = np.flatnonzero(
        stage1_pred == 1
    )

    # --------------------------------------------------------
    # Stage 2
    # Only flows predicted malicious by Stage 1
    # --------------------------------------------------------

    if len(malicious_indices):

        stage2_pred = (
            stage2.predict(
                X[malicious_indices]
            )
            .astype(int)
        )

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

    return (
        final_labels.tolist(),
        stage1_pred,
    )


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print(
        "===== XSENTINEL FINAL TEST EVALUATION ====="
    )

    print()

    test_path = (
        PROC_DIR / "test.parquet"
    )

    if not test_path.exists():

        raise FileNotFoundError(
            "test.parquet missing. "
            "Run preprocess.py first."
        )

    # --------------------------------------------------------
    # Load artifacts BEFORE test evaluation
    # --------------------------------------------------------

    features = load_json(
        ART_DIR / "feature_list.json"
    )

    selected_mapping = load_json(
        ART_DIR
        / "stage2_class_mapping.json"
    )

    class_mapping = load_json(
        ART_DIR / "class_mapping.json"
    )

    stage2_id_to_class = {
        int(k): v
        for k, v
        in selected_mapping[
            "stage2_id_to_class"
        ].items()
    }

    labels = sorted(
        class_mapping[
            "class_to_id"
        ],
        key=lambda c:
            class_mapping[
                "class_to_id"
            ][c],
    )

    stage1, stage2, selected = (
        load_selected_models()
    )

    print(
        "Selected pipeline:"
    )

    print(
        f"  Stage 1: {selected['stage1']}"
    )

    print(
        f"  Stage 2: {selected['stage2']}"
    )

    print(
        f"  Selection metric: "
        f"{selected['selection_metric']}"
    )

    print(
        f"  Validation macro F1: "
        f"{selected['validation_f1_macro']:.6f}"
    )

    # --------------------------------------------------------
    # Load sealed test
    # --------------------------------------------------------

    print()
    print(
        "Opening sealed test split..."
    )

    test = pd.read_parquet(
        test_path
    )

    print(
        f"Test rows: {len(test):,}"
    )

    print(
        f"Selected features: {len(features)}"
    )

    # --------------------------------------------------------
    # Leakage checks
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
        if c not in test.columns
    ]

    if missing:

        raise ValueError(
            f"Missing test features: {missing}"
        )

    # --------------------------------------------------------
    # Test arrays
    # --------------------------------------------------------

    X_test = test[
        features
    ].to_numpy(
        dtype=np.float32
    )

    y_true = test[
        "class"
    ].tolist()

    y1_true = test[
        "is_malicious"
    ].to_numpy(
        dtype=np.int32
    )

    # --------------------------------------------------------
    # FINAL prediction
    # --------------------------------------------------------

    print()
    print(
        "Running final predictions..."
    )

    y_pred, y1_pred = (
        predict_pipeline(
            stage1,
            stage2,
            X_test,
            stage2_id_to_class,
        )
    )

    # ========================================================
    # End-to-end 9-class metrics
    # ========================================================

    accuracy = accuracy_score(
        y_true,
        y_pred,
    )

    precision_macro = precision_score(
        y_true,
        y_pred,
        labels=labels,
        average="macro",
        zero_division=0,
    )

    recall_macro = recall_score(
        y_true,
        y_pred,
        labels=labels,
        average="macro",
        zero_division=0,
    )

    f1_macro = f1_score(
        y_true,
        y_pred,
        labels=labels,
        average="macro",
        zero_division=0,
    )

    precision_weighted = precision_score(
        y_true,
        y_pred,
        labels=labels,
        average="weighted",
        zero_division=0,
    )

    recall_weighted = recall_score(
        y_true,
        y_pred,
        labels=labels,
        average="weighted",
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

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=labels,
    )

    # ========================================================
    # Stage-1 diagnostic metrics
    # ========================================================

    stage1_accuracy = accuracy_score(
        y1_true,
        y1_pred,
    )

    stage1_precision = precision_score(
        y1_true,
        y1_pred,
        zero_division=0,
    )

    stage1_recall = recall_score(
        y1_true,
        y1_pred,
        zero_division=0,
    )

    stage1_f1 = f1_score(
        y1_true,
        y1_pred,
        zero_division=0,
    )

    # ========================================================
    # Stage-2 ORACLE diagnostic
    #
    # Evaluate Stage 2 on truly malicious test samples.
    #
    # This is NOT the end-to-end score.
    # It measures Stage-2 classification independently from
    # Stage-1 routing errors.
    # ========================================================

    malicious_mask = (
        test["is_malicious"]
        .to_numpy()
        == 1
    )

    malicious_test = test.loc[
        malicious_mask
    ]

    X2_test = malicious_test[
        features
    ].to_numpy(
        dtype=np.float32
    )

    y2_true_labels = malicious_test[
        "class"
    ].tolist()

    stage2_pred_ids = (
        stage2.predict(X2_test)
        .astype(int)
    )

    y2_pred_labels = [
        stage2_id_to_class[
            int(pred)
        ]
        for pred
        in stage2_pred_ids
    ]

    attack_labels = [
        label
        for label in labels
        if label != "Benign"
    ]

    stage2_macro_f1 = f1_score(
        y2_true_labels,
        y2_pred_labels,
        labels=attack_labels,
        average="macro",
        zero_division=0,
    )

    stage2_report = classification_report(
        y2_true_labels,
        y2_pred_labels,
        labels=attack_labels,
        output_dict=True,
        zero_division=0,
    )

    # ========================================================
    # Save metrics
    # ========================================================

    test_metrics = {

        "evaluation_type":
            "final sealed test",

        "selected_model":
            selected,

        "n_test":
            int(len(test)),

        "n_features":
            int(len(features)),

        "overall": {

            "accuracy":
                float(accuracy),

            "precision_macro":
                float(precision_macro),

            "recall_macro":
                float(recall_macro),

            "f1_macro":
                float(f1_macro),

            "precision_weighted":
                float(precision_weighted),

            "recall_weighted":
                float(recall_weighted),

            "f1_weighted":
                float(f1_weighted),
        },

        "stage1_binary": {

            "accuracy":
                float(stage1_accuracy),

            "precision":
                float(stage1_precision),

            "recall":
                float(stage1_recall),

            "f1":
                float(stage1_f1),
        },

        "stage2_oracle": {

            "n_malicious":
                int(len(malicious_test)),

            "f1_macro":
                float(stage2_macro_f1),

            "per_class":
                stage2_report,
        },

        "per_class":
            report,

        "confusion_matrix": {

            "labels":
                labels,

            "matrix":
                cm.tolist(),
        },
    }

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

    if "test" in metrics:

        print()
        print(
            "WARNING: existing test metrics "
            "will be overwritten."
        )

    metrics[
        "test"
    ] = test_metrics

    metrics_path.write_text(
        json.dumps(
            metrics,
            indent=2,
        )
    )

    # ========================================================
    # Save confusion matrix separately
    # ========================================================

    cm_df = pd.DataFrame(
        cm,
        index=labels,
        columns=labels,
    )

    cm_df.index.name = "true_class"
    cm_df.columns.name = "predicted_class"

    cm_df.to_csv(
        ART_DIR
        / "test_confusion_matrix.csv"
    )

    # ========================================================
    # Save predictions
    # ========================================================

    predictions = pd.DataFrame({

        "flow_uid":
            test["flow_uid"].values,

        "true_class":
            y_true,

        "predicted_class":
            y_pred,

        "true_is_malicious":
            y1_true,

        "predicted_is_malicious":
            y1_pred,
    })

    predictions.to_parquet(
        PROC_DIR
        / "test_predictions.parquet",
        index=False,
    )

    # ========================================================
    # Console output
    # ========================================================

    print()
    print(
        "===== FINAL TEST RESULTS ====="
    )

    print(
        f"Accuracy:           "
        f"{accuracy:.6f}"
    )

    print(
        f"Macro Precision:    "
        f"{precision_macro:.6f}"
    )

    print(
        f"Macro Recall:       "
        f"{recall_macro:.6f}"
    )

    print(
        f"Macro F1:           "
        f"{f1_macro:.6f}"
    )

    print(
        f"Weighted F1:        "
        f"{f1_weighted:.6f}"
    )

    print()
    print(
        "===== STAGE 1 ====="
    )

    print(
        f"Binary Accuracy:    "
        f"{stage1_accuracy:.6f}"
    )

    print(
        f"Binary Precision:   "
        f"{stage1_precision:.6f}"
    )

    print(
        f"Binary Recall:      "
        f"{stage1_recall:.6f}"
    )

    print(
        f"Binary F1:          "
        f"{stage1_f1:.6f}"
    )

    print()
    print(
        "===== STAGE 2 ORACLE ====="
    )

    print(
        f"Malicious samples:  "
        f"{len(malicious_test):,}"
    )

    print(
        f"Macro F1:           "
        f"{stage2_macro_f1:.6f}"
    )

    print()
    print(
        "===== PER-CLASS RESULTS ====="
    )

    for label in labels:

        values = report[label]

        print(
            f"{label:15s} "
            f"P={values['precision']:.4f} "
            f"R={values['recall']:.4f} "
            f"F1={values['f1-score']:.4f} "
            f"N={int(values['support']):,}"
        )

    print()
    print(
        "Saved -> artifacts/metrics.json"
    )

    print(
        "Saved -> "
        "artifacts/test_confusion_matrix.csv"
    )

    print(
        "Saved -> "
        "data/processed/test_predictions.parquet"
    )

    print()
    print(
        "FINAL TEST EVALUATION COMPLETE."
    )

    print(
        "Do not use these test results "
        "for further model selection or tuning."
    )


if __name__ == "__main__":
    main()