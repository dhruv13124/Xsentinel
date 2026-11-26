"""Train XSentinel Stage-1 and Stage-2 RF/XGBoost models.

Stage 1:
    Benign vs Malicious

Stage 2:
    Attack-family classification

Important:
- Uses TRAIN split only for fitting.
- Never opens test.parquet.
- Validation is used only for a quick diagnostic snapshot.
- Uses the 40 features selected by features.py.
- Uses train-only class weights from class_weights.json.
- Does NOT oversample or use SMOTE.
- Does NOT refit the preprocessing scaler.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import psutil

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from xgboost import XGBClassifier


ROOT = Path(__file__).resolve().parent
PROC_DIR = ROOT / "data" / "processed"
ART_DIR = ROOT / "artifacts"

SEED = 42


# ------------------------------------------------------------
# Loading
# ------------------------------------------------------------

def load_train_val() -> tuple[pd.DataFrame, pd.DataFrame]:

    train_path = PROC_DIR / "train.parquet"
    val_path = PROC_DIR / "val.parquet"

    if not train_path.exists():
        raise FileNotFoundError(
            "train.parquet not found. Run preprocess.py first."
        )

    if not val_path.exists():
        raise FileNotFoundError(
            "val.parquet not found. Run preprocess.py first."
        )

    train = pd.read_parquet(train_path)
    val = pd.read_parquet(val_path)

    return train, val


def load_json(path: Path):

    if not path.exists():
        raise FileNotFoundError(
            f"Required artifact not found: {path}"
        )

    return json.loads(path.read_text())


def load_features() -> list[str]:

    features = load_json(
        ART_DIR / "feature_list.json"
    )

    if not isinstance(features, list) or not features:
        raise ValueError(
            "feature_list.json must contain a non-empty list."
        )

    return features


# ------------------------------------------------------------
# Resource profiling
# ------------------------------------------------------------

def process_memory_mb(
    process: psutil.Process,
) -> float:

    return (
        process.memory_info().rss
        / (1024 * 1024)
    )


def fit_with_resource_profile(
    model,
    X,
    y,
    sample_weight=None,
):

    process = psutil.Process()

    cpu_samples = []
    memory_samples = []

    stop_flag = threading.Event()

    def monitor():

        while not stop_flag.is_set():

            try:

                cpu_samples.append(
                    psutil.cpu_percent(
                        interval=0.2
                    )
                )

                memory_samples.append(
                    process_memory_mb(
                        process
                    )
                )

            except psutil.Error:
                pass

    monitor_thread = threading.Thread(
        target=monitor,
        daemon=True,
    )

    start = time.perf_counter()

    try:

        monitor_thread.start()

        model.fit(
            X,
            y,
            sample_weight=sample_weight,
        )

    finally:

        stop_flag.set()
        monitor_thread.join()

    elapsed = (
        time.perf_counter()
        - start
    )

    memory_samples.append(
        process_memory_mb(process)
    )

    resources = {

        "training_time_s":
            round(elapsed, 3),

        "peak_memory_mb":
            round(
                max(memory_samples),
                2,
            )
            if memory_samples
            else None,

        "peak_cpu_percent":
            round(
                max(cpu_samples),
                2,
            )
            if cpu_samples
            else None,

        "avg_cpu_percent":
            round(
                float(
                    np.mean(cpu_samples)
                ),
                2,
            )
            if cpu_samples
            else None,

        "n_rows":
            int(len(X)),

        "n_features":
            int(X.shape[1]),
    }

    return model, resources


# ------------------------------------------------------------
# Models
# ------------------------------------------------------------

def make_rf():

    return RandomForestClassifier(

        n_estimators=200,

        max_depth=20,

        min_samples_leaf=2,

        n_jobs=-1,

        random_state=SEED,
    )


def make_xgb_binary():

    return XGBClassifier(

        n_estimators=300,

        max_depth=8,

        learning_rate=0.05,

        subsample=0.9,

        colsample_bytree=0.9,

        objective="binary:logistic",

        eval_metric="logloss",

        tree_method="hist",

        n_jobs=-1,

        random_state=SEED,
    )


def make_xgb_multiclass(
    num_classes: int,
):

    return XGBClassifier(

        n_estimators=300,

        max_depth=8,

        learning_rate=0.05,

        subsample=0.9,

        colsample_bytree=0.9,

        objective="multi:softprob",

        num_class=num_classes,

        eval_metric="mlogloss",

        tree_method="hist",

        n_jobs=-1,

        random_state=SEED,
    )


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    ART_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(
        "Loading training and validation data..."
    )

    train, val = load_train_val()

    features = load_features()

    weights_data = load_json(
        ART_DIR / "class_weights.json"
    )

    mapping_data = load_json(
        ART_DIR / "class_mapping.json"
    )

    # --------------------------------------------------------
    # Validate features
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
        if c not in train.columns
    ]

    if missing:

        raise ValueError(
            f"Features missing from train: {missing}"
        )

    print(
        f"Training rows: {len(train):,}"
    )

    print(
        f"Validation rows: {len(val):,}"
    )

    print(
        f"Selected features: {len(features)}"
    )

    # --------------------------------------------------------
    # Convert selected features
    # --------------------------------------------------------

    X_train = train[
        features
    ].to_numpy(
        dtype=np.float32
    )

    X_val = val[
        features
    ].to_numpy(
        dtype=np.float32
    )

    # ========================================================
    # STAGE 1
    # Benign vs Malicious
    # ========================================================

    print()
    print(
        "========== STAGE 1 =========="
    )

    y1_train = train[
        "is_malicious"
    ].to_numpy(
        dtype=np.int32
    )

    y1_val = val[
        "is_malicious"
    ].to_numpy(
        dtype=np.int32
    )

    stage1_weights = {
        int(k): float(v)
        for k, v
        in weights_data[
            "stage1_by_is_malicious"
        ].items()
    }

    sw1 = np.array(
        [
            stage1_weights[int(y)]
            for y in y1_train
        ],
        dtype=np.float32,
    )

    print(
        "Training Stage-1 Random Forest..."
    )

    stage1_rf, res_s1_rf = (
        fit_with_resource_profile(
            make_rf(),
            X_train,
            y1_train,
            sample_weight=sw1,
        )
    )

    print(
        "Training Stage-1 XGBoost..."
    )

    stage1_xgb, res_s1_xgb = (
        fit_with_resource_profile(
            make_xgb_binary(),
            X_train,
            y1_train,
            sample_weight=sw1,
        )
    )

    # ========================================================
    # STAGE 2
    # Malicious traffic only
    # ========================================================

    print()
    print(
        "========== STAGE 2 =========="
    )

    malicious_train = train[
        train["is_malicious"] == 1
    ].copy()

    malicious_val = val[
        val["is_malicious"] == 1
    ].copy()

    # Canonical ordering from class_mapping.json
    class_to_id = mapping_data[
        "class_to_id"
    ]

    attack_classes = sorted(
        [
            c
            for c in class_to_id
            if c != "Benign"
        ],
        key=lambda c: class_to_id[c],
    )

    # XGBoost requires contiguous labels:
    # 0 ... num_attack_classes-1
    attack_to_stage2_id = {
        attack: i
        for i, attack
        in enumerate(attack_classes)
    }

    stage2_id_to_attack = {
        i: attack
        for attack, i
        in attack_to_stage2_id.items()
    }

    print(
        "Stage-2 attack mapping:"
    )

    for attack, idx in (
        attack_to_stage2_id.items()
    ):

        print(
            f"  {idx}: {attack}"
        )

    X2_train = malicious_train[
        features
    ].to_numpy(
        dtype=np.float32
    )

    X2_val = malicious_val[
        features
    ].to_numpy(
        dtype=np.float32
    )

    y2_train = malicious_train[
        "class"
    ].map(
        attack_to_stage2_id
    )

    y2_val = malicious_val[
        "class"
    ].map(
        attack_to_stage2_id
    )

    if y2_train.isna().any():

        unknown = malicious_train.loc[
            y2_train.isna(),
            "class",
        ].unique()

        raise ValueError(
            "Unknown Stage-2 training "
            f"classes: {unknown}"
        )

    if y2_val.isna().any():

        unknown = malicious_val.loc[
            y2_val.isna(),
            "class",
        ].unique()

        raise ValueError(
            "Unknown Stage-2 validation "
            f"classes: {unknown}"
        )

    y2_train = y2_train.to_numpy(
        dtype=np.int32
    )

    y2_val = y2_val.to_numpy(
        dtype=np.int32
    )

    stage2_weights = weights_data[
        "stage2_by_class"
    ]

    sw2 = malicious_train[
        "class"
    ].map(
        stage2_weights
    ).to_numpy(
        dtype=np.float32
    )

    if np.isnan(sw2).any():

        raise ValueError(
            "Missing Stage-2 class weights."
        )

    print(
        f"Stage-2 training rows: "
        f"{len(X2_train):,}"
    )

    print(
        "Training Stage-2 Random Forest..."
    )

    stage2_rf, res_s2_rf = (
        fit_with_resource_profile(
            make_rf(),
            X2_train,
            y2_train,
            sample_weight=sw2,
        )
    )

    print(
        "Training Stage-2 XGBoost..."
    )

    stage2_xgb, res_s2_xgb = (
        fit_with_resource_profile(
            make_xgb_multiclass(
                len(attack_classes)
            ),
            X2_train,
            y2_train,
            sample_weight=sw2,
        )
    )

    # ========================================================
    # Validation diagnostics
    # ========================================================

    print()
    print(
        "===== VALIDATION SNAPSHOT ====="
    )

    pred_s1_rf = stage1_rf.predict(
        X_val
    )

    pred_s1_xgb = stage1_xgb.predict(
        X_val
    )

    print(
        "Stage1 RF binary F1:",
        f1_score(
            y1_val,
            pred_s1_rf,
            zero_division=0,
        ),
    )

    print(
        "Stage1 XGB binary F1:",
        f1_score(
            y1_val,
            pred_s1_xgb,
            zero_division=0,
        ),
    )

    if len(X2_val):

        pred_s2_rf = stage2_rf.predict(
            X2_val
        )

        pred_s2_xgb = stage2_xgb.predict(
            X2_val
        )

        print(
            "Stage2 RF macro F1:",
            f1_score(
                y2_val,
                pred_s2_rf,
                average="macro",
                zero_division=0,
            ),
        )

        print(
            "Stage2 XGB macro F1:",
            f1_score(
                y2_val,
                pred_s2_xgb,
                average="macro",
                zero_division=0,
            ),
        )

    # ========================================================
    # Save artifacts
    # ========================================================

    print()
    print(
        "Saving model artifacts..."
    )

    joblib.dump(
        stage1_rf,
        ART_DIR / "stage1_rf.joblib",
    )

    joblib.dump(
        stage1_xgb,
        ART_DIR / "stage1_xgb.joblib",
    )

    joblib.dump(
        stage2_rf,
        ART_DIR / "stage2_rf.joblib",
    )

    joblib.dump(
        stage2_xgb,
        ART_DIR / "stage2_xgb.joblib",
    )

    (
        ART_DIR
        / "stage2_class_mapping.json"
    ).write_text(
        json.dumps(
            {
                "class_to_stage2_id":
                    attack_to_stage2_id,

                "stage2_id_to_class": {
                    str(k): v
                    for k, v
                    in stage2_id_to_attack.items()
                },
            },
            indent=2,
        )
    )

    resources = {

        "stage1_rf":
            res_s1_rf,

        "stage1_xgb":
            res_s1_xgb,

        "stage2_rf":
            res_s2_rf,

        "stage2_xgb":
            res_s2_xgb,

        "training_strategy": {
            "oversampling": False,
            "smote": False,
            "class_weighting":
                "train-only sample weights",
            "selected_features":
                len(features),
        },
    }

    (
        ART_DIR
        / "training_resources.json"
    ).write_text(
        json.dumps(
            resources,
            indent=2,
        )
    )

    print(
        "Training complete."
    )

    print(
        "Models saved in ml/artifacts/"
    )


if __name__ == "__main__":
    main()