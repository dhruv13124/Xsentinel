"""
XSentinel Malicious Explanation Validation

Reads ONE malicious flow from the sealed CICIDS2017 test set
and runs it through the deployed XSentinel pipeline with
SHAP + LIME enabled.

This script:
    - does NOT train anything
    - does NOT modify the test set
    - does NOT block anything
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd


# ============================================================
# PATH SETUP
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(
        0,
        str(ML_DIR),
    )


from predict_flow import (
    FEATURES,
    predict_flow,
)


# ============================================================
# DATASET
# ============================================================

TEST_FILE = (
    ROOT
    / "ml"
    / "data"
    / "processed"
    / "test.parquet"
)


def main():

    print()
    print("=" * 72)
    print(
        "XSENTINEL MALICIOUS EXPLANATION VALIDATION"
    )
    print("=" * 72)

    print(
        f"Test dataset: {TEST_FILE}"
    )

    # --------------------------------------------------------
    # Read only the columns needed for this test
    # --------------------------------------------------------

    columns = (
        ["flow_uid", "class", "is_malicious"]
        + FEATURES
    )

    df = pd.read_parquet(
        TEST_FILE,
        columns=columns,
    )

    print(
        f"Loaded test rows: {len(df):,}"
    )

    # --------------------------------------------------------
    # Select malicious flows only
    # --------------------------------------------------------

    malicious = df[
        df["is_malicious"] == 1
    ]

    print(
        f"Malicious test rows: "
        f"{len(malicious):,}"
    )

    if malicious.empty:

        raise RuntimeError(
            "No malicious rows found "
            "in sealed test set."
        )

    # --------------------------------------------------------
    # Start with a DoS sample.
    #
    # DoS has many test examples, so this is better for the
    # first explanation validation than using a rare class.
    # --------------------------------------------------------

    candidates = malicious[
        malicious["class"] == "DoS"
    ]

    if candidates.empty:

        raise RuntimeError(
            "No DoS samples found."
        )

    # Deterministic selection.
    # We are NOT searching for a correctly predicted row.
    sample = candidates.iloc[0]

    true_class = str(
        sample["class"]
    )

    flow_uid = sample[
        "flow_uid"
    ]

    # --------------------------------------------------------
    # Exact model feature dictionary
    # --------------------------------------------------------

    flow_features = {

        feature:
            float(sample[feature])

        for feature
        in FEATURES
    }

    print()
    print("-" * 72)

    print(
        f"Flow UID:   {flow_uid}"
    )

    print(
        f"True class: {true_class}"
    )

    print(
        f"Features:   {len(flow_features)}"
    )

    print("-" * 72)

    print()
    print(
        "Running deployed model with "
        "SHAP + LIME..."
    )

    print(
        "This can take longer than normal "
        "inference because LIME generates "
        "perturbed samples."
    )

    # --------------------------------------------------------
    # COMPLETE XSENTINEL PIPELINE
    # --------------------------------------------------------

    result = predict_flow(
        flow_features,
        explain=True,
    )

    prediction = result[
        "prediction"
    ]

    risk = result[
        "risk"
    ]

    response = result[
        "response"
    ]

    explanation = result[
        "explanation"
    ]

    # --------------------------------------------------------
    # PREDICTION
    # --------------------------------------------------------

    print()
    print("=" * 72)
    print(
        "PREDICTION"
    )
    print("=" * 72)

    print(
        f"True class:     "
        f"{true_class}"
    )

    print(
        f"Stage 1:        "
        f"{prediction['stage1']}"
    )

    print(
        "Malicious conf: "
        f"{prediction['stage1_malicious_confidence']:.6f}"
    )

    print(
        f"Stage 2:        "
        f"{prediction['stage2']}"
    )

    if (
        prediction["stage2_confidence"]
        is not None
    ):

        print(
            "Attack conf:    "
            f"{prediction['stage2_confidence']:.6f}"
        )

    print(
        f"Final class:    "
        f"{prediction['final_class']}"
    )

    correct = (
        prediction["final_class"]
        == true_class
    )

    print(
        f"Correct:        {correct}"
    )

    # --------------------------------------------------------
    # RISK / RESPONSE
    # --------------------------------------------------------

    print()
    print("=" * 72)
    print(
        "RISK / RESPONSE"
    )
    print("=" * 72)

    print(
        f"Risk score: "
        f"{risk['risk_score']}"
    )

    print(
        f"Risk level: "
        f"{risk['risk_level']}"
    )

    print(
        f"Recommended: "
        f"{risk['recommended_action']}"
    )

    print(
        f"Response mode: "
        f"{response['mode']}"
    )

    print(
        f"Response action: "
        f"{response['action']}"
    )

    print(
        "Containment recommended: "
        f"{response['containment_recommended']}"
    )

    # --------------------------------------------------------
    # EXPLANATION CHECK
    # --------------------------------------------------------

    print()
    print("=" * 72)
    print(
        "EXPLANATION VALIDATION"
    )
    print("=" * 72)

    if explanation is None:

        print(
            "FAIL: No explanation returned."
        )

        return

    stage1_exp = explanation.get(
        "stage1"
    )

    stage2_exp = explanation.get(
        "stage2"
    )

    print(
        "Stage-1 explanation: "
        f"{'PASS' if stage1_exp else 'FAIL'}"
    )

    print(
        "Stage-2 explanation: "
        f"{'PASS' if stage2_exp else 'FAIL'}"
    )

    # --------------------------------------------------------
    # TOP SHAP FEATURES
    # --------------------------------------------------------

    if stage1_exp:

        print()
        print(
            "STAGE-1 SHAP — "
            "model feature influences"
        )
        print("-" * 72)

        shap_values = (
            stage1_exp.get(
                "shap",
                []
            )
        )

        for item in shap_values[:10]:

            print(
                f"{item}"
            )

        print()
        print(
            "STAGE-1 LIME — "
            "local model influences"
        )
        print("-" * 72)

        lime_values = (
            stage1_exp.get(
                "lime",
                []
            )
        )

        for item in lime_values[:10]:

            print(
                f"{item}"
            )

    # --------------------------------------------------------
    # STAGE-2 EXPLANATIONS
    # --------------------------------------------------------

    if stage2_exp:

        print()
        print(
            "STAGE-2 SHAP — "
            "attack-family model influences"
        )
        print("-" * 72)

        shap_values = (
            stage2_exp.get(
                "shap",
                []
            )
        )

        for item in shap_values[:10]:

            print(
                f"{item}"
            )

        print()
        print(
            "STAGE-2 LIME — "
            "local model influences"
        )
        print("-" * 72)

        lime_values = (
            stage2_exp.get(
                "lime",
                []
            )
        )

        for item in lime_values[:10]:

            print(
                f"{item}"
            )

    print()
    print("=" * 72)

    print(
        "Explanation pipeline completed."
    )

    print(
        "NOTE: SHAP/LIME describe model "
        "influence, not network-attack causation."
    )

    print("=" * 72)


if __name__ == "__main__":
    main()
    