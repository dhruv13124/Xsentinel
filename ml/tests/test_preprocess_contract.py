from __future__ import annotations

import pandas as pd
import pytest

from preprocess import normalize_label, validate_required_columns


def test_missing_required_column_names_file_and_column() -> None:
    df = pd.DataFrame(
        {
            "Flow ID": ["f1"],
            "Source IP": ["10.0.0.1"],
            "Source Port": [1234],
            "Destination IP": ["10.0.0.2"],
            "Destination Port": [80],
            "Label": ["BENIGN"],
        }
    )

    with pytest.raises(ValueError, match="sample.csv: missing required column\\(s\\): Timestamp"):
        validate_required_columns(df, "sample.csv")


def test_unmapped_label_stops_pipeline() -> None:
    with pytest.raises(ValueError, match="Unmapped CICIDS2017 label"):
        normalize_label("Unknown Attack")


def test_garbled_dash_web_attack_normalizes() -> None:
    assert normalize_label(" Web Attack \ufffd Brute Force ") == "Web Attack"
