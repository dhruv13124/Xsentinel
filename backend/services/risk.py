from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from risk import calculate_risk


def compute_risk(
    predicted_label: str,
    p_malicious: float | None,
    p_class: float | None,
) -> dict[str, Any]:
    """
    Uses the validated XSentinel risk policy from ml/risk.py.

    Malicious:
        30% Stage-1 confidence
        30% Stage-2 confidence
        40% attack severity

    Benign:
        risk = 0
        level = LOW
    """

    stage1_conf = float(p_malicious or 0.0)
    stage2_conf = float(p_class or 0.0)

    return calculate_risk(
        predicted_label,
        stage1_conf,
        stage2_conf,
    )