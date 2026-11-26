"""XSentinel strict preprocessing for CICIDS2017
(TrafficLabelling / GeneratedLabelledFlows).

Order of operations:
  1. Load every CSV, strip column names, validate required columns.
  2. Assign flow_uid to every raw row.
  3. Normalize labels through class_mapping.json.
  4. Clean: drop all-empty rows and rows containing NaN/Inf features.
  5. Remove conflicting-label feature groups.
  6. Deduplicate on FEATURES + class.
  7. Stratified train/test split FIRST, then validation from train.
  8. Fit scaler on TRAIN ONLY and calculate class weights on TRAIN ONLY.
  9. Draw SHAP/LIME background samples from TRAIN ONLY.
 10. Assert no leakage and write parquet files + split_manifest.json.

Balancing:
No synthetic rows are created here. class_weights.json is calculated
using the training split only.

If SMOTE is later used, it must be applied inside train.py to the
training split only and after feature selection.

Scaling:
The parquet files contain UNSCALED cleaned features.
scaler.joblib is fitted using TRAIN ONLY.

Metadata:
Flow ID, IP addresses, ports and Timestamp are never model features.
They are retained separately for test-time incident information.

Usage:
  python3 ml/preprocess.py --raw ml/data/raw

Development:
  python3 ml/preprocess.py --raw ml/data/raw --dev-max-per-class 20000
"""

import argparse
import hashlib
import json
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


ML_DIR = Path(__file__).resolve().parent


REQUIRED_METADATA = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Timestamp",
]

LABEL_COL = "Label"

META_RENAME = {
    "Flow ID": "flow_id_orig",
    "Source IP": "src_ip",
    "Source Port": "src_port",
    "Destination IP": "dst_ip",
    "Destination Port": "dst_port",
    "Timestamp": "timestamp",
}

BENIGN = "Benign"


# ============================================================
# Exceptions
# ============================================================

class PreprocessError(Exception):
    """Raised for any data problem that must stop preprocessing."""


def fail(msg):
    raise PreprocessError(msg)


# ============================================================
# Label normalization
# ============================================================

def norm_label(s) -> str:
    """
    Lowercase a label and collapse runs of non-alphanumeric
    characters into one space.
    """
    return re.sub(
        r"[^a-z0-9]+",
        " ",
        str(s).lower()
    ).strip()


# ============================================================
# CSV loading
# ============================================================

def read_csv_robust(path: Path) -> pd.DataFrame:
    """
    CICIDS2017 contains some labels encoded with cp1252.
    Try several compatible encodings.
    """

    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return pd.read_csv(
                path,
                encoding=enc,
                low_memory=False,
            )

        except UnicodeDecodeError:
            continue

    fail(f"{path.name}: could not decode file")


# ============================================================
# Duplicate column handling
# ============================================================

def drop_duplicate_named_columns(
    df: pd.DataFrame,
    fname: str
) -> pd.DataFrame:
    """
    CICIDS2017 contains a duplicated 'Fwd Header Length' column.

    pandas normally renames the second occurrence to:
        Fwd Header Length.1

    We only remove the duplicate if its values are actually
    identical to the original column.
    """

    drop = []

    for c in df.columns:

        m = re.fullmatch(r"(.+)\.(\d+)", c)

        if m and m.group(1) in df.columns:

            original = m.group(1)

            a = pd.to_numeric(
                df[c],
                errors="coerce",
            )

            b = pd.to_numeric(
                df[original],
                errors="coerce",
            )

            if not a.equals(b):

                fail(
                    f"{fname}: column {c!r} differs from "
                    f"{original!r}; refusing to drop it silently"
                )

            drop.append(c)

    return df.drop(columns=drop)


# ============================================================
# Load raw CICIDS2017
# ============================================================

def load_raw(raw_dir: Path):

    files = sorted(raw_dir.glob("*.csv"))

    if not files:
        fail(f"No CSV files found in {raw_dir}")

    frames = []

    ref_cols = None

    offset = 0

    empty_dropped = 0

    for f in files:

        df = read_csv_robust(f)

        # Remove spaces around column names
        df.columns = [
            str(c).strip()
            for c in df.columns
        ]

        # ----------------------------------------------------
        # Create unique raw-row identifier BEFORE cleaning
        # ----------------------------------------------------

        df["flow_uid"] = np.arange(
            offset,
            offset + len(df),
            dtype="int64",
        )

        offset += len(df)

        # ----------------------------------------------------
        # Drop completely empty rows
        # ----------------------------------------------------

        n0 = len(df)

        df = df.dropna(
            how="all",
            subset=[
                c
                for c in df.columns
                if c != "flow_uid"
            ],
        )

        empty_dropped += n0 - len(df)

        # ----------------------------------------------------
        # Validate metadata
        # ----------------------------------------------------

        missing = [
            c
            for c in REQUIRED_METADATA + [LABEL_COL]
            if c not in df.columns
        ]

        if missing:

            fail(
                f"{f.name}: missing required column(s) "
                f"{missing}. Columns found: "
                f"{list(df.columns)[:12]}..."
            )

        # ----------------------------------------------------
        # Handle duplicate named columns
        # ----------------------------------------------------

        df = drop_duplicate_named_columns(
            df,
            f.name,
        )

        # ----------------------------------------------------
        # Make sure all files have same schema
        # ----------------------------------------------------

        if ref_cols is None:

            ref_cols = list(df.columns)

        elif set(df.columns) != set(ref_cols):

            diff = sorted(
                set(df.columns)
                ^ set(ref_cols)
            )

            fail(
                f"{f.name}: columns differ "
                f"from the first file: {diff}"
            )

        # Force identical column ordering
        df = df[ref_cols].copy()

        df["source_file"] = f.name

        frames.append(df)

    return (
        pd.concat(
            frames,
            ignore_index=True,
        ),
        offset,
        empty_dropped,
    )


# ============================================================
# Class mapping
# ============================================================

def load_mapping(path: Path):

    with open(
        path,
        encoding="utf-8",
    ) as fh:

        m = json.load(fh)

    norm_map = {
        norm_label(k): v
        for k, v
        in m["raw_to_class"].items()
    }

    class_to_id = m["class_to_id"]

    bad = sorted(
        set(norm_map.values())
        - set(class_to_id)
    )

    if bad:

        fail(
            f"class_mapping.json: classes "
            f"{bad} have no id in class_to_id"
        )

    return norm_map, class_to_id


# ============================================================
# Hash split IDs
# ============================================================

def sha(arr: np.ndarray) -> str:

    return hashlib.sha256(
        np.sort(arr)
        .astype("int64")
        .tobytes()
    ).hexdigest()


# ============================================================
# Main preprocessing pipeline
# ============================================================

def run(argv=None) -> dict:

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--raw",
        type=Path,
        default=ML_DIR / "data" / "raw",
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=ML_DIR / "data" / "processed",
    )

    parser.add_argument(
        "--artifacts",
        type=Path,
        default=ML_DIR / "artifacts",
    )

    parser.add_argument(
        "--class-mapping",
        type=Path,
        default=None,
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
    )

    parser.add_argument(
        "--test-size",
        type=float,
        default=0.20,
    )

    parser.add_argument(
        "--val-size",
        type=float,
        default=0.15,
        help="fraction of the TRAIN part",
    )

    parser.add_argument(
        "--background-per-class",
        type=int,
        default=200,
    )

    parser.add_argument(
        "--dev-max-per-class",
        type=int,
        default=0,
        help=(
            "DEV ONLY: cap rows per class after dedup. "
            "Never use this for paper results."
        ),
    )

    parser.add_argument(
        "--allow-missing-classes",
        action="store_true",
    )

    args = parser.parse_args(argv)

    # ========================================================
    # Setup
    # ========================================================

    mapping_path = (
        args.class_mapping
        or args.artifacts / "class_mapping.json"
    )

    args.out.mkdir(
        parents=True,
        exist_ok=True,
    )

    args.artifacts.mkdir(
        parents=True,
        exist_ok=True,
    )

    norm_map, class_to_id = load_mapping(
        mapping_path
    )

    # ========================================================
    # 1-2. Load raw dataset
    # ========================================================

    df, raw_rows, empty_dropped = load_raw(
        args.raw
    )

    # ========================================================
    # 3. Normalize labels
    # ========================================================

    if df[LABEL_COL].isna().any():

        fail(
            f"{int(df[LABEL_COL].isna().sum())} "
            f"rows have an empty Label"
        )

    keys = df[LABEL_COL].map(
        norm_label
    )

    unmapped = sorted(
        set(
            df.loc[
                ~keys.isin(norm_map),
                LABEL_COL,
            ].astype(str)
        )
    )

    if unmapped:

        fail(
            f"Unmapped label(s): {unmapped}. "
            f"Add them to {mapping_path.name}; "
            f"nothing is silently grouped as 'Other'."
        )

    df["class"] = keys.map(
        norm_map
    )

    present = set(
        df["class"].unique()
    )

    missing_classes = sorted(
        set(class_to_id)
        - present
    )

    if (
        missing_classes
        and not args.allow_missing_classes
    ):

        fail(
            f"Classes with no rows: "
            f"{missing_classes}. "
            f"Check the dataset files."
        )

    # ========================================================
    # 4. Identify model features
    # ========================================================

    meta_cols = REQUIRED_METADATA

    non_feature = (
        set(meta_cols)
        | {
            LABEL_COL,
            "flow_uid",
            "source_file",
            "class",
        }
    )

    feat_cols = [
        c
        for c in df.columns
        if c not in non_feature
    ]

    flow_id_unique_ratio = float(
        df["Flow ID"].nunique()
        / max(1, len(df))
    )

    # Convert all features to numeric
    X = (
        df[feat_cols]
        .apply(
            pd.to_numeric,
            errors="coerce",
        )
        .replace(
            [np.inf, -np.inf],
            np.nan,
        )
    )

    # ========================================================
    # Remove NaN / Inf feature rows
    # ========================================================

    bad = (
        X.isna()
        .any(axis=1)
        .to_numpy()
    )

    nan_inf_dropped = int(
        bad.sum()
    )

    keep = ~bad

    df = (
        df.loc[keep]
        .reset_index(drop=True)
    )

    X = (
        X.loc[keep]
        .reset_index(drop=True)
    )

    # ========================================================
    # 5. Feature-vector conflict detection
    # ========================================================

    # Hash every feature vector.
    #
    # Metadata and labels are NOT included.
    h = pd.util.hash_pandas_object(
        X.astype("float64"),
        index=False,
    ).to_numpy()

    cls_arr = (
        df["class"]
        .to_numpy()
    )

    key = pd.DataFrame(
        {
            "h": h,
            "c": cls_arr,
        }
    )

    # --------------------------------------------------------
    # Find feature vectors having MORE THAN ONE label.
    #
    # Example:
    #
    # same features -> Benign
    # same features -> DoS
    #
    # These samples are ambiguous and are removed completely.
    # --------------------------------------------------------

    classes_per_hash = (
        key.groupby("h")["c"]
        .nunique()
    )

    conflict_hashes = set(
        classes_per_hash[
            classes_per_hash > 1
        ].index
    )

    conflict_groups = len(
        conflict_hashes
    )

    conflict_mask = (
        key["h"]
        .isin(conflict_hashes)
        .to_numpy()
    )

    conflict_rows_removed = int(
        conflict_mask.sum()
    )

    # Remove ALL rows belonging to conflicting groups
    if conflict_rows_removed:

        df = (
            df.loc[~conflict_mask]
            .reset_index(drop=True)
        )

        X = (
            X.loc[~conflict_mask]
            .reset_index(drop=True)
        )

        h = h[~conflict_mask]

    # ========================================================
    # 6. Remove true duplicates
    # ========================================================

    # Rebuild key after removing conflicting groups.
    cls_arr = (
        df["class"]
        .to_numpy()
    )

    key = pd.DataFrame(
        {
            "h": h,
            "c": cls_arr,
        }
    )

    # Same features + same class = duplicate
    dup = (
        key.duplicated(
            keep="first"
        )
        .to_numpy()
    )

    dup_removed = int(
        dup.sum()
    )

    df = (
        df.loc[~dup]
        .reset_index(drop=True)
    )

    X = (
        X.loc[~dup]
        .reset_index(drop=True)
    )

    h = h[~dup]

    # ========================================================
    # Construct model dataset
    # ========================================================

    data = X.copy()

    data.insert(
        0,
        "flow_uid",
        df["flow_uid"].to_numpy(),
    )

    data["class"] = (
        df["class"]
        .to_numpy()
    )

    data["class_id"] = (
        data["class"]
        .map(class_to_id)
        .astype("int64")
    )

    data["is_malicious"] = (
        data["class"] != BENIGN
    ).astype("int8")

    # Internal feature-vector hash.
    # Removed before writing parquet.
    data["_h"] = h

    # ========================================================
    # Development subsampling
    # ========================================================

    if args.dev_max_per_class:

        rng = np.random.default_rng(
            args.seed
        )

        picks = []

        for _, idx in (
            data.groupby("class")
            .indices.items()
        ):

            if len(idx) > args.dev_max_per_class:

                chosen = rng.choice(
                    idx,
                    args.dev_max_per_class,
                    replace=False,
                )

            else:

                chosen = idx

            picks.append(chosen)

        sel = np.sort(
            np.concatenate(picks)
        )

        data = (
            data.iloc[sel]
            .reset_index(drop=True)
        )

        df = (
            df.iloc[sel]
            .reset_index(drop=True)
        )

        print(
            "WARNING: --dev-max-per-class is on; "
            "class balance is distorted. "
            "Do not report these results."
        )

    # ========================================================
    # Check class sizes
    # ========================================================

    counts = (
        data["class"]
        .value_counts()
    )

    too_small = counts[
        counts < 3
    ]

    if len(too_small):

        fail(
            "Too few rows to split into "
            f"train/val/test: {too_small.to_dict()}"
        )

    for c, n in counts.items():

        if n < 20:

            print(
                f"WARNING: class {c!r} has only "
                f"{n} rows after cleaning/dedup; "
                f"its metrics will be unreliable."
            )

    # ========================================================
    # 7. Split
    #
    # Test FIRST.
    # Validation is then taken from remaining training data.
    # ========================================================

    idx = np.arange(
        len(data)
    )

    y = (
        data["class_id"]
        .to_numpy()
    )

    tr, te = train_test_split(
        idx,
        test_size=args.test_size,
        stratify=y,
        random_state=args.seed,
    )

    tr, va = train_test_split(
        tr,
        test_size=args.val_size,
        stratify=y[tr],
        random_state=args.seed,
    )

    train, val, test = (
        data.iloc[s]
        .reset_index(drop=True)

        for s in (
            tr,
            va,
            te,
        )
    )

    # ========================================================
    # 8. Fit scaler on TRAIN ONLY
    # ========================================================

    all_features = list(
        feat_cols
    )

    scaler = StandardScaler().fit(
        train[all_features]
        .astype("float64")
    )

    # ========================================================
    # Class weights from TRAIN ONLY
    # ========================================================

    n_tr = (
        train["class"]
        .value_counts()
    )

    n_mal = int(
        train["is_malicious"]
        .sum()
    )

    n_ben = int(
        len(train) - n_mal
    )

    stage1_w = {

        "0": (
            len(train)
            / (2 * max(1, n_ben))
        ),

        "1": (
            len(train)
            / (2 * max(1, n_mal))
        ),
    }

    mal_counts = n_tr.drop(
        BENIGN,
        errors="ignore",
    )

    stage2_w = {

        c: float(
            mal_counts.sum()
            / (
                len(mal_counts)
                * n
            )
        )

        for c, n
        in mal_counts.items()
    }

    class_weights = {

        "stage1_by_is_malicious":
            stage1_w,

        "stage2_by_class":
            stage2_w,

        "computed_on":
            "train only",

        "train_class_counts": {
            c: int(n)
            for c, n
            in n_tr.items()
        },
    }

    # ========================================================
    # 9. SHAP / LIME background sample
    # TRAIN ONLY
    # ========================================================

    rng = np.random.default_rng(
        args.seed
    )

    bg_idx = []

    for _, ix in (
        train.groupby("class")
        .indices.items()
    ):

        bg_idx.append(

            rng.choice(
                ix,
                min(
                    len(ix),
                    args.background_per_class,
                ),
                replace=False,
            )
        )

    background = (
        train.iloc[
            np.sort(
                np.concatenate(bg_idx)
            )
        ]
        .reset_index(drop=True)
    )

    # ========================================================
    # Test metadata
    # ========================================================

    uid_to_pos = pd.Series(
        np.arange(len(df)),
        index=df["flow_uid"].to_numpy(),
    )

    meta_src = df.iloc[
        uid_to_pos.loc[
            test["flow_uid"].to_numpy()
        ].to_numpy()
    ]

    test_meta = (
        meta_src[
            [
                "flow_uid",
                *meta_cols,
                "source_file",
                LABEL_COL,
            ]
        ]
        .rename(
            columns={
                **META_RENAME,
                LABEL_COL: "raw_label",
            }
        )
        .reset_index(drop=True)
    )

    # ========================================================
    # 10. Leakage assertions
    # ========================================================

    s_tr = set(
        train["flow_uid"]
    )

    s_va = set(
        val["flow_uid"]
    )

    s_te = set(
        test["flow_uid"]
    )

    assert not (
        s_tr & s_va
    )

    assert not (
        s_tr & s_te
    )

    assert not (
        s_va & s_te
    )

    assert (
        len(s_tr)
        + len(s_va)
        + len(s_te)
        == len(data)
    ), "splits do not cover the data"

    assert (
        set(test_meta["flow_uid"])
        == s_te
    ), "test and test_meta differ"

    assert (
        len(test_meta)
        == len(test)
    ), "test and test_meta lengths differ"

    assert (
        test_meta["flow_uid"]
        .to_numpy()
        == test["flow_uid"]
        .to_numpy()
    ).all(), "test_meta order differs"

    assert (
        set(background["flow_uid"])
        <= s_tr
    ), "background_sample is not a subset of train"

    # ========================================================
    # Metadata leakage check
    # ========================================================

    forbidden = {
        norm_label(c)
        for c in (
            meta_cols
            + [
                LABEL_COL,
                "flow_uid",
            ]
        )
    }

    leaked = [

        c
        for c in all_features
        if norm_label(c)
        in forbidden
    ]

    assert not leaked, (
        f"metadata columns found "
        f"among features: {leaked}"
    )

    # ========================================================
    # Duplicate check
    # ========================================================

    assert not data.duplicated(
        ["_h", "class_id"]
    ).any(), (
        "duplicate feature+class rows remain"
    )

    # ========================================================
    # Conflicting feature-vector check
    # ========================================================

    remaining_conflicts = (
        data.groupby("_h")["class_id"]
        .nunique()
        .gt(1)
        .sum()
    )

    assert (
        remaining_conflicts == 0
    ), (
        "conflicting-label feature vectors "
        "remain after cleaning"
    )

    # ========================================================
    # Cross-split identical feature vectors
    # ========================================================

    cross_split_feature_overlap = int(

        sum(

            len(
                np.intersect1d(
                    a["_h"].to_numpy(),
                    b["_h"].to_numpy(),
                )
            )

            for a, b in (

                (train, val),

                (train, test),

                (val, test),

            )
        )
    )

    # Strict leakage requirement
    assert (
        cross_split_feature_overlap == 0
    ), (
        "identical feature vectors occur "
        "across train/validation/test splits"
    )

    # ========================================================
    # Write processed datasets
    # ========================================================

    def out(d):

        d = (
            d.drop(
                columns=["_h"]
            )
            .copy()
        )

        d[all_features] = (
            d[all_features]
            .astype("float32")
        )

        return d

    out(train).to_parquet(
        args.out / "train.parquet",
        index=False,
    )

    out(val).to_parquet(
        args.out / "val.parquet",
        index=False,
    )

    out(test).to_parquet(
        args.out / "test.parquet",
        index=False,
    )

    out(background).to_parquet(
        args.out / "background_sample.parquet",
        index=False,
    )

    test_meta.to_parquet(
        args.out / "test_meta.parquet",
        index=False,
    )

    # ========================================================
    # Save split flow IDs
    # ========================================================

    split_ids = pd.concat(

        [

            pd.DataFrame(
                {
                    "flow_uid": sorted(s),
                    "split": n,
                }
            )

            for n, s in (

                ("train", s_tr),

                ("val", s_va),

                ("test", s_te),

            )

        ],

        ignore_index=True,
    )

    split_ids.to_parquet(
        args.out / "split_ids.parquet",
        index=False,
    )

    # ========================================================
    # Save artifacts
    # ========================================================

    joblib.dump(
        scaler,
        args.artifacts / "scaler.joblib",
    )

    (
        args.artifacts
        / "all_features.json"
    ).write_text(

        json.dumps(
            all_features,
            indent=2,
        )
    )

    (
        args.artifacts
        / "class_weights.json"
    ).write_text(

        json.dumps(
            class_weights,
            indent=2,
        )
    )

    # ========================================================
    # Manifest
    # ========================================================

    def per_split(d):

        return {

            c: int(n)

            for c, n in (
                d["class"]
                .value_counts()
                .items()
            )
        }

    manifest = {

        "created_utc":
            datetime.now(
                timezone.utc
            ).isoformat(),

        "seed":
            args.seed,

        "test_size":
            args.test_size,

        "val_size_of_train":
            args.val_size,

        "dev_subsample":
            bool(
                args.dev_max_per_class
            ),

        "class_mapping_sha256":
            hashlib.sha256(
                mapping_path.read_bytes()
            ).hexdigest(),

        "raw_rows":
            int(raw_rows),

        "empty_rows_dropped":
            int(empty_dropped),

        "nan_or_inf_rows_dropped":
            nan_inf_dropped,

        "label_conflict_feature_groups":
            int(conflict_groups),

        "label_conflict_rows_removed":
            int(conflict_rows_removed),

        "duplicates_removed":
            int(dup_removed),

        "flow_id_unique_ratio":
            flow_id_unique_ratio,

        "cross_split_identical_feature_vectors":
            cross_split_feature_overlap,

        "n_features":
            len(all_features),

        "metadata_columns":
            meta_cols,

        "counts": {

            "train":
                len(train),

            "val":
                len(val),

            "test":
                len(test),
        },

        "class_counts": {

            "train":
                per_split(train),

            "val":
                per_split(val),

            "test":
                per_split(test),
        },

        "flow_uid_sha256": {

            "train":
                sha(
                    np.array(
                        sorted(s_tr)
                    )
                ),

            "val":
                sha(
                    np.array(
                        sorted(s_va)
                    )
                ),

            "test":
                sha(
                    np.array(
                        sorted(s_te)
                    )
                ),
        },

        "flow_uid_lists":
            "see split_ids.parquet "
            "(flow_uid, split)",
    }

    (
        args.out
        / "split_manifest.json"
    ).write_text(

        json.dumps(
            manifest,
            indent=2,
        )
    )

    # ========================================================
    # Final summary
    # ========================================================

    summary = {

        "raw_rows":
            manifest["raw_rows"],

        "empty_rows_dropped":
            manifest["empty_rows_dropped"],

        "nan_or_inf_rows_dropped":
            manifest["nan_or_inf_rows_dropped"],

        "label_conflict_feature_groups":
            manifest["label_conflict_feature_groups"],

        "label_conflict_rows_removed":
            manifest["label_conflict_rows_removed"],

        "duplicates_removed":
            manifest["duplicates_removed"],

        "cross_split_identical_feature_vectors":
            manifest[
                "cross_split_identical_feature_vectors"
            ],

        "counts":
            manifest["counts"],

        "n_features":
            manifest["n_features"],
    }

    print(
        json.dumps(
            summary,
            indent=2,
        )
    )

    print(
        "All leakage assertions passed."
    )

    return manifest


# ============================================================
# CLI
# ============================================================

def main(argv=None):

    try:

        run(argv)

    except PreprocessError as e:

        print(
            f"ERROR: {e}",
            file=sys.stderr,
        )

        sys.exit(1)


if __name__ == "__main__":
    main()