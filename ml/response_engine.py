"""
XSentinel Automated Response Engine

Consumes the output of the risk-scoring engine and determines
the appropriate defensive response.

Current mode: SIMULATION

No firewall rules or network configuration are modified.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ART_DIR = ROOT / "artifacts"

RISK_FILE = ART_DIR / "risk_result.json"
EXPLANATION_FILE = ART_DIR / "local_explanation.json"
OUTPUT_FILE = ART_DIR / "response_result.json"


# ------------------------------------------------------------
# Response policy
# ------------------------------------------------------------

RESPONSE_POLICY = {

    "LOW": {
        "action": "LOG",
        "priority": "LOW",
        "containment": False,
        "description": "Record the event for audit purposes.",
    },

    "MODERATE": {
        "action": "MONITOR",
        "priority": "MEDIUM",
        "containment": False,
        "description": "Log the event and increase monitoring.",
    },

    "HIGH": {
        "action": "SOC_ALERT",
        "priority": "HIGH",
        "containment": False,
        "description": "Generate an alert for SOC analyst review.",
    },

    "VERY HIGH": {
        "action": "PRIORITY_SOC_ALERT",
        "priority": "VERY HIGH",
        "containment": False,
        "description": (
            "Generate a priority SOC alert and "
            "recommend immediate investigation."
        ),
    },

    "CRITICAL": {
        "action": "CONTAINMENT_RECOMMENDED",
        "priority": "CRITICAL",
        "containment": True,
        "description": (
            "Generate a critical SOC alert and "
            "recommend containment of the suspicious source."
        ),
    },
}


# ------------------------------------------------------------
# Response decision
# ------------------------------------------------------------

def determine_response(
    risk_result: dict,
) -> dict:

    risk_level = risk_result.get(
        "risk_level"
    )

    if risk_level not in RESPONSE_POLICY:

        raise ValueError(
            f"Unknown risk level: {risk_level}"
        )

    policy = RESPONSE_POLICY[
        risk_level
    ]

    response = {

        "mode":
            "SIMULATION",

        "action":
            policy["action"],

        "priority":
            policy["priority"],

        "containment_recommended":
            policy["containment"],

        "status":
            "TRIGGERED",

        "description":
            policy["description"],

        "timestamp_utc":
            datetime.now(
                timezone.utc
            ).isoformat(),
    }

    return response


# ------------------------------------------------------------
# Build complete SOC alert
# ------------------------------------------------------------

def build_alert(
    risk_result: dict,
    response: dict,
    explanation: dict | None = None,
) -> dict:

    alert = {

        "alert_type":
            "XSENTINEL_SECURITY_ALERT",

        "predicted_class":
            risk_result[
                "predicted_class"
            ],

        "risk_score":
            risk_result[
                "risk_score"
            ],

        "risk_level":
            risk_result[
                "risk_level"
            ],

        "stage1_confidence":
            risk_result[
                "stage1_confidence"
            ],

        "stage2_confidence":
            risk_result.get(
                "stage2_confidence"
            ),

        "attack_severity":
            risk_result[
                "attack_severity"
            ],

        "response":
            response,
    }

    # Add flow information if available.
    if explanation is not None:

        alert["flow_uid"] = (
            explanation.get(
                "flow_uid"
            )
        )

        alert["known_class"] = (
            explanation.get(
                "known_class"
            )
        )

        alert["explanation_available"] = True

    else:

        alert["flow_uid"] = None
        alert["known_class"] = None
        alert["explanation_available"] = False

    return alert


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print(
        "===== XSENTINEL AUTOMATED RESPONSE ENGINE ====="
    )

    # --------------------------------------------------------
    # Load risk result
    # --------------------------------------------------------

    if not RISK_FILE.exists():

        raise FileNotFoundError(
            "risk_result.json not found. "
            "Run risk.py first."
        )

    risk_result = json.loads(
        RISK_FILE.read_text()
    )

    # --------------------------------------------------------
    # Load local explanation if available
    # --------------------------------------------------------

    explanation = None

    if EXPLANATION_FILE.exists():

        explanation = json.loads(
            EXPLANATION_FILE.read_text()
        )

    # --------------------------------------------------------
    # Determine defensive response
    # --------------------------------------------------------

    response = determine_response(
        risk_result
    )

    # --------------------------------------------------------
    # Build SOC alert
    # --------------------------------------------------------

    alert = build_alert(
        risk_result,
        response,
        explanation,
    )

    # --------------------------------------------------------
    # Print result
    # --------------------------------------------------------

    print()

    if alert["flow_uid"] is not None:

        print(
            f"Flow UID: "
            f"{alert['flow_uid']}"
        )

    print(
        f"Attack: "
        f"{alert['predicted_class']}"
    )

    print(
        f"Risk score: "
        f"{alert['risk_score']}/100"
    )

    print(
        f"Risk level: "
        f"{alert['risk_level']}"
    )

    print()

    print(
        f"Response action: "
        f"{response['action']}"
    )

    print(
        f"Priority: "
        f"{response['priority']}"
    )

    print(
        f"Mode: "
        f"{response['mode']}"
    )

    print(
        f"Status: "
        f"{response['status']}"
    )

    print(
        f"Containment recommended: "
        f"{response['containment_recommended']}"
    )

    print()

    print(
        f"Description: "
        f"{response['description']}"
    )

    # --------------------------------------------------------
    # Save
    # --------------------------------------------------------

    OUTPUT_FILE.write_text(
        json.dumps(
            alert,
            indent=2,
        )
    )

    print()
    print(
        "Saved -> "
        "artifacts/response_result.json"
    )

    print()
    print(
        "No firewall/network changes "
        "were performed."
    )


if __name__ == "__main__":
    main()