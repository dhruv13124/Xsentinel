"""
XSentinel Live ML Inference

Purpose:
    Convert a completed real network flow into the exact
    40-feature representation expected by XSentinel and run
    the deployed Stage-1 / Stage-2 ML pipeline.

IMPORTANT:
    - Observation mode only.
    - No firewall modification.
    - No IP blocking.
    - SHAP/LIME disabled initially for performance.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


# ============================================================
# PATH SETUP
# ============================================================

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(
        0,
        str(ML_DIR),
    )


# ============================================================
# XSENTINEL MODULES
# ============================================================

from predict_flow import predict_flow

from backend.services.live_capture import LiveFlow
from backend.services.live_features import (
    extract_features,
    validate_features,
)


# ============================================================
# LIVE INFERENCE
# ============================================================

def predict_live_flow(
    flow: LiveFlow,
    explain: bool = False,
) -> dict[str, Any]:
    """
    Run one completed real network flow through XSentinel.

    Pipeline:

        LiveFlow
            ->
        40 features
            ->
        Stage-1 RF
            ->
        Benign / Malicious
            ->
        Stage-2 RF if malicious
            ->
        Risk
            ->
        Response

    This function performs NO firewall action.
    """

    # --------------------------------------------------------
    # Extract exact 40-feature dictionary
    # --------------------------------------------------------

    features = extract_features(
        flow
    )

    # --------------------------------------------------------
    # Validate before sending to ML
    # --------------------------------------------------------

    validate_features(
        features
    )

    # --------------------------------------------------------
    # Run existing deployed XSentinel pipeline
    # --------------------------------------------------------

    result = predict_flow(
        features,
        explain=explain,
    )

    # --------------------------------------------------------
    # Add real network metadata
    #
    # Metadata is NOT passed into the model.
    # --------------------------------------------------------

    result["metadata"] = {
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,

        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,

        "protocol": flow.protocol,

        "duration_seconds": (
            flow.duration_seconds
        ),

        "total_packets": len(
            flow.packets
        ),

        "forward_packets": len(
            flow.forward_packets
        ),

        "backward_packets": len(
            flow.backward_packets
        ),

        "completion_reason": getattr(
            flow,
            "completion_reason",
            "UNKNOWN",
        ),
    }

    result["runtime"] = {
        "traffic_source": (
            "LIVE_NETWORK"
        ),

        "interface": "en0",

        "mode": (
            "OBSERVATION_ONLY"
        ),

        "blocking_enabled": False,

        "explanation_enabled": explain,
    }

    return result


# ============================================================
# PRINT RESULT
# ============================================================

def print_live_prediction(
    result: dict[str, Any],
) -> None:

    metadata = result[
        "metadata"
    ]

    prediction = result[
        "prediction"
    ]

    risk = result[
        "risk"
    ]

    response = result[
        "response"
    ]

    print()

    print("=" * 72)
    print(
        "XSENTINEL LIVE ML PREDICTION"
    )
    print("=" * 72)

    print(
        f"Flow:        "
        f"{metadata['src_ip']}:"
        f"{metadata['src_port']}"
        " -> "
        f"{metadata['dst_ip']}:"
        f"{metadata['dst_port']}"
    )

    protocol_name = (
        "TCP"
        if metadata["protocol"] == 6
        else "UDP"
    )

    print(
        f"Protocol:    {protocol_name}"
    )

    print(
        f"Packets:     "
        f"{metadata['total_packets']}"
    )

    print(
        f"Duration:    "
        f"{metadata['duration_seconds']:.6f} sec"
    )

    print(
        f"Completed:   "
        f"{metadata['completion_reason']}"
    )

    print("-" * 72)

    print(
        f"Stage 1:     "
        f"{prediction['stage1']}"
    )

    print(
        "Malicious confidence: "
        f"{prediction['stage1_malicious_confidence']:.6f}"
    )

    if (
        prediction["stage1"]
        == "Malicious"
    ):

        print(
            f"Stage 2:     "
            f"{prediction['stage2']}"
        )

        print(
            "Attack confidence:    "
            f"{prediction['stage2_confidence']:.6f}"
        )

    print(
        f"Final class: "
        f"{prediction['final_class']}"
    )

    print("-" * 72)

    print(
        f"Risk:        {risk}"
    )

    print(
        f"Response:    {response}"
    )

    print("-" * 72)

    print(
        "Mode:        OBSERVATION ONLY"
    )

    print(
        "Blocking:    DISABLED"
    )

    print("=" * 72)
    