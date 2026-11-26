"""XSentinel Policy-Based Risk Scoring Engine.

Converts model predictions and confidence signals into an
interpretable cybersecurity risk score from 0 to 100.

IMPORTANT:
- This score is NOT learned by the ML model.
- Attack severity values are explicit XSentinel policy values.
- Model confidence and severity are kept conceptually separate.
"""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ART_DIR = ROOT / "artifacts"


# ------------------------------------------------------------
# XSentinel attack severity policy
# ------------------------------------------------------------

ATTACK_SEVERITY = {
    "Benign": 0,
    "Port Scan": 35,
    "Brute Force": 50,
    "Web Attack": 65,
    "Botnet": 70,
    "DoS": 75,
    "DDoS": 80,
    "Infiltration": 90,
    "Heartbleed": 95,
}


# ------------------------------------------------------------
# Risk level
# ------------------------------------------------------------

def get_risk_level(score: float) -> str:

    if score < 20:
        return "LOW"

    if score < 40:
        return "MODERATE"

    if score < 60:
        return "HIGH"

    if score < 80:
        return "VERY HIGH"

    return "CRITICAL"


# ------------------------------------------------------------
# Recommended response
# ------------------------------------------------------------

def get_recommended_action(
    risk_level: str,
) -> str:

    actions = {

        "LOW":
            "Log activity",

        "MODERATE":
            "Monitor traffic",

        "HIGH":
            "Generate SOC alert",

        "VERY HIGH":
            "Generate priority alert and investigate source",

        "CRITICAL":
            "Generate critical alert and recommend containment",
    }

    return actions[risk_level]


# ------------------------------------------------------------
# Risk calculation
# ------------------------------------------------------------

def calculate_risk(
    predicted_class: str,
    stage1_confidence: float,
    stage2_confidence: float | None = None,
) -> dict:

    if predicted_class not in ATTACK_SEVERITY:

        raise ValueError(
            f"Unknown predicted class: "
            f"{predicted_class}"
        )

    if not 0 <= stage1_confidence <= 1:

        raise ValueError(
            "stage1_confidence must "
            "be between 0 and 1."
        )

    # --------------------------------------------------------
    # Benign traffic
    # --------------------------------------------------------

    if predicted_class == "Benign":

        risk_score = 0.0

        risk_level = get_risk_level(
            risk_score
        )

        return {

            "predicted_class":
                predicted_class,

            "stage1_confidence":
                float(stage1_confidence),

            "stage2_confidence":
                None,

            "attack_severity":
                0,

            "risk_score":
                risk_score,

            "risk_level":
                risk_level,

            "recommended_action":
                get_recommended_action(
                    risk_level
                ),
        }

    # --------------------------------------------------------
    # Malicious traffic requires Stage-2 confidence
    # --------------------------------------------------------

    if stage2_confidence is None:

        raise ValueError(
            "stage2_confidence is required "
            "for malicious predictions."
        )

    if not 0 <= stage2_confidence <= 1:

        raise ValueError(
            "stage2_confidence must "
            "be between 0 and 1."
        )

    severity = ATTACK_SEVERITY[
        predicted_class
    ]

    # --------------------------------------------------------
    # Policy formula
    #
    # 30% Stage-1 detection confidence
    # 30% Stage-2 classification confidence
    # 40% attack severity
    #
    # All components normalized to 0-100.
    # --------------------------------------------------------

    detection_component = (
        stage1_confidence * 100
    )

    classification_component = (
        stage2_confidence * 100
    )

    severity_component = float(
        severity
    )

    risk_score = (
        0.30 * detection_component
        + 0.30 * classification_component
        + 0.40 * severity_component
    )

    risk_score = round(
        min(
            max(risk_score, 0.0),
            100.0,
        ),
        2,
    )

    risk_level = get_risk_level(
        risk_score
    )

    return {

        "predicted_class":
            predicted_class,

        "stage1_confidence":
            round(
                float(stage1_confidence),
                4,
            ),

        "stage2_confidence":
            round(
                float(stage2_confidence),
                4,
            ),

        "attack_severity":
            severity,

        "components": {

            "detection_confidence":
                round(
                    detection_component,
                    2,
                ),

            "classification_confidence":
                round(
                    classification_component,
                    2,
                ),

            "attack_severity":
                severity_component,
        },

        "weights": {

            "detection_confidence":
                0.30,

            "classification_confidence":
                0.30,

            "attack_severity":
                0.40,
        },

        "risk_score":
            risk_score,

        "risk_level":
            risk_level,

        "recommended_action":
            get_recommended_action(
                risk_level
            ),
    }


# ------------------------------------------------------------
# Demonstration using latest local explanation
# ------------------------------------------------------------

def main():

    print(
        "===== XSENTINEL RISK ENGINE ====="
    )

    explanation_path = (
        ART_DIR
        / "local_explanation.json"
    )

    if not explanation_path.exists():

        raise FileNotFoundError(
            "local_explanation.json missing. "
            "Run local_explain.py first."
        )

    data = json.loads(
        explanation_path.read_text()
    )

    predicted_class = data[
        "predicted_class"
    ]

    stage1_confidence = data[
        "stage1"
    ][
        "malicious_probability"
    ]

    stage2_confidence = data[
        "stage2"
    ][
        "probability"
    ]

    result = calculate_risk(
        predicted_class,
        stage1_confidence,
        stage2_confidence,
    )

    print()
    print(
        f"Prediction: "
        f"{result['predicted_class']}"
    )

    print(
        f"Stage-1 confidence: "
        f"{result['stage1_confidence']:.4f}"
    )

    if (
        result[
            "stage2_confidence"
        ]
        is not None
    ):

        print(
            f"Stage-2 confidence: "
            f"{result['stage2_confidence']:.4f}"
        )

    print(
        f"Attack severity: "
        f"{result['attack_severity']}/100"
    )

    print()
    print(
        f"Risk score: "
        f"{result['risk_score']}/100"
    )

    print(
        f"Risk level: "
        f"{result['risk_level']}"
    )

    print(
        f"Recommended action: "
        f"{result['recommended_action']}"
    )

    output_path = (
        ART_DIR
        / "risk_result.json"
    )

    output_path.write_text(
        json.dumps(
            result,
            indent=2,
        )
    )

    print()
    print(
        "Saved -> "
        "artifacts/risk_result.json"
    )


if __name__ == "__main__":
    main()