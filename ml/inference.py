"""
XSentinel Unified Inference Pipeline

Runs the complete XSentinel decision pipeline:

Prediction + SHAP/LIME
        ↓
Risk Scoring
        ↓
Automated Response
        ↓
Final Security Alert

NOTE:
This version reuses the already-tested XSentinel modules rather
than duplicating their logic.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


# ------------------------------------------------------------
# Paths
# ------------------------------------------------------------

ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = ROOT.parent
ART_DIR = ROOT / "artifacts"

LOCAL_EXPLAIN_SCRIPT = ROOT / "local_explain.py"
RISK_SCRIPT = ROOT / "risk.py"
RESPONSE_SCRIPT = ROOT / "response_engine.py"

EXPLANATION_FILE = ART_DIR / "local_explanation.json"
RISK_FILE = ART_DIR / "risk_result.json"
RESPONSE_FILE = ART_DIR / "response_result.json"

FINAL_OUTPUT_FILE = ART_DIR / "xsentinel_alert.json"


# ------------------------------------------------------------
# Helper: run one pipeline component
# ------------------------------------------------------------

def run_component(name: str, script: Path) -> None:

    print()
    print("=" * 60)
    print(f"Running: {name}")
    print("=" * 60)

    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(PROJECT_ROOT),
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"{name} failed with "
            f"exit code {result.returncode}"
        )


# ------------------------------------------------------------
# JSON loader
# ------------------------------------------------------------

def load_json(path: Path) -> dict:

    if not path.exists():
        raise FileNotFoundError(
            f"Expected output file not found: {path}"
        )

    return json.loads(
        path.read_text()
    )


# ------------------------------------------------------------
# Build final XSentinel alert
# ------------------------------------------------------------

def build_final_alert(
    explanation: dict,
    risk: dict,
    response: dict,
) -> dict:

    final_alert = {

        "system":
            "XSentinel",

        "flow_uid":
            explanation.get(
                "flow_uid"
            ),

        "known_class":
            explanation.get(
                "known_class"
            ),

        "prediction": {

            "stage1":
                explanation.get(
                    "stage1"
                ),

            "stage2":
                explanation.get(
                    "stage2"
                ),

            "final_class":
                risk.get(
                    "predicted_class"
                ),
        },

        "risk": {

            "score":
                risk.get(
                    "risk_score"
                ),

            "level":
                risk.get(
                    "risk_level"
                ),

            "attack_severity":
                risk.get(
                    "attack_severity"
                ),

            "recommended_action":
                risk.get(
                    "recommended_action"
                ),
        },

        "explainability": {

            "shap_available":
                True,

            "lime_available":
                True,

            "local_explanation_file":
                "local_explanation.json",
        },

        "response":
            response.get(
                "response"
            ),

    }

    return final_alert


# ------------------------------------------------------------
# Main XSentinel pipeline
# ------------------------------------------------------------

def main():

    print()
    print(
        "=============================================="
    )
    print(
        "       XSENTINEL UNIFIED INFERENCE"
    )
    print(
        "=============================================="
    )

    # --------------------------------------------------------
    # Step 1
    # Detection + Classification + SHAP + LIME
    # --------------------------------------------------------

    run_component(
        "Detection + Classification + Explainability",
        LOCAL_EXPLAIN_SCRIPT,
    )

    # --------------------------------------------------------
    # Step 2
    # Risk scoring
    # --------------------------------------------------------

    run_component(
        "Risk Scoring Engine",
        RISK_SCRIPT,
    )

    # --------------------------------------------------------
    # Step 3
    # Automated response
    # --------------------------------------------------------

    run_component(
        "Automated Response Engine",
        RESPONSE_SCRIPT,
    )

    # --------------------------------------------------------
    # Load generated results
    # --------------------------------------------------------

    explanation = load_json(
        EXPLANATION_FILE
    )

    risk = load_json(
        RISK_FILE
    )

    response = load_json(
        RESPONSE_FILE
    )

    # --------------------------------------------------------
    # Build final alert
    # --------------------------------------------------------

    final_alert = build_final_alert(
        explanation,
        risk,
        response,
    )

    # --------------------------------------------------------
    # Save final alert
    # --------------------------------------------------------

    FINAL_OUTPUT_FILE.write_text(
        json.dumps(
            final_alert,
            indent=2,
        )
    )

    # --------------------------------------------------------
    # Display final result
    # --------------------------------------------------------

    print()
    print(
        "=============================================="
    )
    print(
        "          XSENTINEL FINAL RESULT"
    )
    print(
        "=============================================="
    )

    print()

    print(
        f"Flow UID: "
        f"{final_alert['flow_uid']}"
    )

    if final_alert[
        "known_class"
    ] is not None:

        print(
            f"Known class: "
            f"{final_alert['known_class']}"
        )

    print()

    print(
        f"Prediction: "
        f"{final_alert['prediction']['final_class']}"
    )

    stage1 = final_alert[
        "prediction"
    ][
        "stage1"
    ]

    stage2 = final_alert[
        "prediction"
    ][
        "stage2"
    ]

    if stage1:

        malicious_confidence = (
            stage1.get(
                "malicious_probability"
            )
        )

        if malicious_confidence is not None:

            print(
                "Stage-1 malicious confidence: "
                f"{malicious_confidence:.4f}"
            )

    if stage2:

        attack_confidence = (
            stage2.get(
                "probability"
            )
        )

        if attack_confidence is not None:

            print(
                "Stage-2 attack confidence: "
                f"{attack_confidence:.4f}"
            )

    print()

    print(
        f"Risk score: "
        f"{final_alert['risk']['score']}/100"
    )

    print(
        f"Risk level: "
        f"{final_alert['risk']['level']}"
    )

    print()

    print(
        "SHAP explanation: AVAILABLE"
    )

    print(
        "LIME explanation: AVAILABLE"
    )

    print()

    response_data = (
        final_alert["response"]
    )

    if response_data:

        print(
            f"Response: "
            f"{response_data.get('action')}"
        )

        print(
            f"Priority: "
            f"{response_data.get('priority')}"
        )

        print(
            f"Mode: "
            f"{response_data.get('mode')}"
        )

        print(
            f"Status: "
            f"{response_data.get('status')}"
        )

    print()
    print(
        "=============================================="
    )

    print(
        "Final alert saved -> "
        "artifacts/xsentinel_alert.json"
    )

    print(
        "=============================================="
    )


if __name__ == "__main__":
    main()