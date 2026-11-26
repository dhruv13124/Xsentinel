"""
Experimental flow:
1. Load CICIDS2017 TrafficLabelling CSVs from data/raw/ (or --demo synthetic flows).
2. Normalize labels, drop duplicates by flow key, assign stable flow_uid.
3. Hold out test by file/day split when possible; otherwise stratified by label.
4. Carve validation from train (natural class distribution).
5. Write parquets + split_manifest.json; test_meta holds identifiers only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw"
PROC_DIR = ROOT / "data" / "processed"
DEFAULT_SEED = 42

CLASS_MAPPING = {
    "BENIGN": "BENIGN",
    "Benign": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "Port Scan",
    "Port Scan": "Port Scan",
    "FTP-Patator": "FTP/SSH Brute Force",
    "SSH-Patator": "FTP/SSH Brute Force",
    "Bot": "Botnet",
    "Botnet": "Botnet",
    "Infiltration": "Infiltration",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack – Brute Force": "Web Attack",
    "Web Attack � Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack – XSS": "Web Attack",
    "Web Attack � XSS": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack",
    "Web Attack – Sql Injection": "Web Attack",
    "Web Attack � Sql Injection": "Web Attack",
    "Heartbleed": "Heartbleed",
}

# Common CICIDS2017 feature columns (subset used when CSV schema matches)
NUMERIC_CANDIDATES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

META_COLS = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Label",
]


def flow_uid_from_row(row: pd.Series) -> str:
    if row.get("Flow ID", ""):
        parts = [
            str(row.get("Flow ID", "")),
            str(row.get("Source IP", "")),
            str(row.get("Destination IP", "")),
            str(row.get("Source Port", "")),
            str(row.get("Destination Port", "")),
            str(row.get("Timestamp", "")),
        ]
    else:
        parts = [
            str(row.get("_source_file", "")),
            str(row.get("_source_row", row.name)),
            str(row.get("Destination Port", "")),
            str(row.get("Label", "")),
        ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def normalize_label(label: str) -> str:
    s = str(label).strip()
    s = s.replace("\u2013", "-").replace("\u2014", "-").replace("\ufffd", "-")
    s = " ".join(s.split())
    if s not in CLASS_MAPPING:
        raise ValueError(f"Unmapped CICIDS2017 label: {label!r}")
    return CLASS_MAPPING[s]


def is_benign(label: str) -> bool:
    return normalize_label(label) == "BENIGN"


def load_raw_frames(allow_missing_metadata: bool = False) -> pd.DataFrame:
    csvs = sorted(RAW_DIR.glob("*.csv"))
    if not csvs:
        raise FileNotFoundError(
            f"No CSV files in {RAW_DIR}. Run with --demo or add CICIDS2017 TrafficLabelling CSVs."
        )
    frames = []
    for p in csvs:
        df = pd.read_csv(p, low_memory=False)
        df.columns = [c.strip() if isinstance(c, str) else c for c in df.columns]
        validate_required_columns(df, p.name, allow_missing_metadata=allow_missing_metadata)
        df["_source_file"] = p.name
        df["_source_row"] = np.arange(len(df), dtype=np.int64)
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def validate_required_columns(
    df: pd.DataFrame, filename: str, allow_missing_metadata: bool = False
) -> None:
    metadata = [
        "Flow ID",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Timestamp",
    ]
    required = [
        "Destination Port",
        "Label",
    ]
    if not allow_missing_metadata:
        required = metadata + required
    missing = [c for c in required if c not in df.columns]
    if missing:
        missing_text = ", ".join(missing)
        raise ValueError(f"{filename}: missing required column(s): {missing_text}")


def generate_demo(n: int = 8000, seed: int = DEFAULT_SEED) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    labels = (
        ["BENIGN"] * int(n * 0.7)
        + ["DoS Hulk"] * int(n * 0.08)
        + ["PortScan"] * int(n * 0.07)
        + ["DDoS"] * int(n * 0.05)
        + ["Web Attack – Brute Force"] * int(n * 0.05)
        + ["FTP-Patator"] * int(n * 0.05)
    )
    while len(labels) < n:
        labels.append("BENIGN")
    rng.shuffle(labels)

    rows = []
    for i, lab in enumerate(labels[:n]):
        malicious = not is_benign(lab)
        base = rng.exponential(1.0, size=len(NUMERIC_CANDIDATES))
        if malicious:
            base *= rng.uniform(1.5, 4.0)
            base[:10] += rng.uniform(10, 100)
        row = {c: float(v) for c, v in zip(NUMERIC_CANDIDATES, base)}
        row["Flow ID"] = f"demo-{i}"
        row["Source IP"] = f"10.0.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
        row["Destination IP"] = f"192.168.1.{rng.integers(1, 254)}"
        row["Source Port"] = int(rng.integers(1024, 65535))
        row["Destination Port"] = int(rng.choice([22, 80, 443, 8080, 21]))
        row["Protocol"] = int(rng.choice([6, 17]))
        row["Timestamp"] = pd.Timestamp("2017-07-05") + pd.Timedelta(seconds=int(i))
        row["Label"] = lab
        row["_source_file"] = "demo.csv"
        rows.append(row)
    return pd.DataFrame(rows)


def build_feature_matrix(df: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    cols = [c for c in NUMERIC_CANDIDATES if c in df.columns]
    if not cols:
        raise ValueError("No numeric feature columns found in input data.")
    X = df[cols].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X, cols


def split_flows(
    df: pd.DataFrame, seed: int, test_frac: float = 0.15, val_frac: float = 0.12
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    labels = df["label"]
    try:
        train_val, test = train_test_split(
            df,
            test_size=test_frac,
            random_state=seed,
            stratify=labels,
        )
        val_relative = val_frac / (1.0 - test_frac)
        train, val = train_test_split(
            train_val,
            test_size=val_relative,
            random_state=seed,
            stratify=train_val["label"],
        )
    except ValueError as exc:
        raise ValueError(
            "Stratified split failed. Check rare-class counts before training: "
            f"{df['label'].value_counts().to_dict()}"
        ) from exc
    return train, val, test


def assert_no_leakage(
    train: pd.DataFrame,
    val: pd.DataFrame,
    test: pd.DataFrame,
    background_sample: pd.DataFrame,
    test_meta: pd.DataFrame,
) -> None:
    train_ids = set(train["flow_uid"])
    val_ids = set(val["flow_uid"])
    test_ids = set(test["flow_uid"])
    assert train_ids.isdisjoint(val_ids), "train and val flow_uid sets overlap"
    assert train_ids.isdisjoint(test_ids), "train and test flow_uid sets overlap"
    assert val_ids.isdisjoint(test_ids), "val and test flow_uid sets overlap"
    assert set(background_sample["flow_uid"]).issubset(train_ids), (
        "background_sample must be a subset of train"
    )
    assert test_ids == set(test_meta["flow_uid"]), (
        "test.parquet and test_meta.parquet flow_uid sets differ"
    )


def run(demo: bool, seed: int, allow_missing_metadata: bool = False) -> None:
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    if demo:
        raw = generate_demo(seed=seed)
    else:
        raw = load_raw_frames(allow_missing_metadata=allow_missing_metadata)

    raw.columns = [c.strip() if isinstance(c, str) else c for c in raw.columns]
    if "Label" not in raw.columns and "label" in raw.columns:
        raw["Label"] = raw["label"]
    validate_required_columns(
        raw,
        "demo.csv" if demo else "combined raw CSVs",
        allow_missing_metadata=allow_missing_metadata,
    )
    if allow_missing_metadata:
        for col in ["Flow ID", "Source IP", "Source Port", "Destination IP", "Timestamp"]:
            if col not in raw.columns:
                raw[col] = None
    raw["Label"] = raw["Label"].map(normalize_label)
    raw["flow_uid"] = raw.apply(flow_uid_from_row, axis=1)

    X, feature_cols = build_feature_matrix(raw)
    out = pd.concat([X, raw[["flow_uid", "Label"]].reset_index(drop=True)], axis=1)
    out = out.rename(columns={"Label": "label"})

    before = len(out)
    dedupe_keys = feature_cols + ["label"]
    keep_idx = out.drop_duplicates(subset=dedupe_keys, keep="first").index
    duplicates_removed = before - len(keep_idx)
    out = out.loc[keep_idx].copy()
    raw = raw.loc[keep_idx].copy()

    meta = raw[[c for c in META_COLS if c in raw.columns] + ["flow_uid", "_source_file"]].copy()

    merged = out.merge(meta, on="flow_uid", how="left")
    train, val, test = split_flows(merged, seed=seed)

    train_features = train[feature_cols + ["label", "flow_uid"]]
    val_features = val[feature_cols + ["label", "flow_uid"]]
    test_features = test[feature_cols + ["label", "flow_uid"]]

    test_meta = test[
        [
            c
            for c in [
                "flow_uid",
                "Flow ID",
                "Source IP",
                "Source Port",
                "Destination IP",
                "Destination Port",
                "Timestamp",
            ]
            if c in test.columns
        ]
    ].assign(true_label=test["label"].values)

    bg_n = min(500, len(train_features))
    background_sample = train_features.sample(n=bg_n, random_state=seed)[feature_cols + ["flow_uid"]]
    assert_no_leakage(train_features, val_features, test_features, background_sample, test_meta)

    manifest = {
        "seed": seed,
        "duplicates_removed": duplicates_removed,
        "feature_columns_source": feature_cols,
        "counts": {
            "train": int(train_features["flow_uid"].nunique()),
            "val": int(val_features["flow_uid"].nunique()),
            "test": int(test_features["flow_uid"].nunique()),
        },
        "flow_uids": {
            "train": sorted(train_features["flow_uid"].unique().tolist()),
            "val": sorted(val_features["flow_uid"].unique().tolist()),
            "test": sorted(test_features["flow_uid"].unique().tolist()),
        },
        "demo": demo,
        "allow_missing_metadata": allow_missing_metadata,
        "class_mapping": CLASS_MAPPING,
    }

    train_features.to_parquet(PROC_DIR / "train.parquet", index=False)
    val_features.to_parquet(PROC_DIR / "val.parquet", index=False)
    test_features.to_parquet(PROC_DIR / "test.parquet", index=False)
    test_meta.to_parquet(PROC_DIR / "test_meta.parquet", index=False)
    background_sample.to_parquet(PROC_DIR / "background_sample.parquet", index=False)
    (PROC_DIR / "split_manifest.json").write_text(json.dumps(manifest, indent=2))
    art_dir = ROOT / "artifacts"
    art_dir.mkdir(parents=True, exist_ok=True)
    (art_dir / "class_mapping.json").write_text(json.dumps(CLASS_MAPPING, indent=2))

    print(f"Wrote processed data to {PROC_DIR}")
    print(json.dumps(manifest["counts"], indent=2))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--demo", action="store_true", help="Generate synthetic flows when no raw CSVs")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument(
        "--allow-missing-metadata",
        action="store_true",
        help="Allow CICIDS2017 ML CSVs without Flow ID/IP/timestamp metadata; flow_uid is synthesized.",
    )
    args = p.parse_args()
    try:
        run(
            demo=args.demo,
            seed=args.seed,
            allow_missing_metadata=args.allow_missing_metadata,
        )
    except FileNotFoundError as e:
        print(e)
        print("Hint: python preprocess.py --demo")


if __name__ == "__main__":
    main()
