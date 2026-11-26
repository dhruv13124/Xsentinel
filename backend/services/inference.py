from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


# ---------------------------------------------------------
# Make the ml/ directory importable
# ---------------------------------------------------------

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))


# ---------------------------------------------------------
# Import the validated XSentinel runtime
# ---------------------------------------------------------

from predict_flow import (
    FEATURES,
    STAGE1_NAME,
    STAGE2_NAME,
    predict_flow,
)


class InferenceEngine:
    """
    Backend adapter for the validated XSentinel ML runtime.

    The actual ML pipeline is implemented in:

        ml/predict_flow.py

    Pipeline:

        40 selected flow features
                ↓
        Stage 1 Random Forest
        Benign / Malicious
                ↓
        Stage 2 Random Forest
        Attack classification
                ↓
        Risk scoring
                ↓
        Response policy

    SHAP/LIME explanations are optional and are handled through
    predict_full().
    """

    def __init__(self) -> None:

        self.features = list(FEATURES)

        self.stage1_name = STAGE1_NAME
        self.stage2_name = STAGE2_NAME

        self._ready = bool(self.features)


    # ---------------------------------------------------------
    # Fast inference
    # ---------------------------------------------------------

    def predict(
        self,
        feature_dict: dict[str, float],
    ) -> dict[str, Any]:
        """
        Fast XSentinel prediction.

        SHAP/LIME are disabled here because this function is used
        for streaming and replay where fast inference is required.
        """

        result = predict_flow(
            feature_dict,
            explain=False,
        )

        prediction = result["prediction"]


        # -----------------------------------------------------
        # Stage 1
        # -----------------------------------------------------

        stage1_label = prediction["stage1"]

        stage1_class_id = int(
            prediction["stage1_class_id"]
        )

        p_malicious = float(
            prediction["stage1_malicious_confidence"]
        )


        # -----------------------------------------------------
        # Final prediction
        # -----------------------------------------------------

        predicted_label = prediction["final_class"]


        # -----------------------------------------------------
        # Stage 2
        # -----------------------------------------------------

        stage2_label = prediction.get("stage2")

        stage2_class_id = prediction.get(
            "stage2_class_id"
        )

        stage2_confidence = prediction.get(
            "stage2_confidence"
        )


        # -----------------------------------------------------
        # Confidence
        # -----------------------------------------------------

        if stage2_label is not None:

            p_class = float(stage2_confidence)

            # For malicious traffic, final confidence comes
            # from the Stage-2 attack classifier.
            confidence = p_class

        else:

            p_class = None

            # Stage 2 is skipped for benign traffic.
            # Convert malicious confidence into benign confidence.
            confidence = 1.0 - p_malicious


        # -----------------------------------------------------
        # Backend-compatible response
        # -----------------------------------------------------

        return {

            # Existing frontend/backend fields
            "stage1_malicious_prob": p_malicious,
            "p_malicious": p_malicious,

            "predicted_label": predicted_label,

            "confidence": confidence,

            "p_class": p_class,

            "stage2_label": stage2_label,


            # Detailed Stage-1 information
            "stage1": {
                "label": stage1_label,
                "class_id": stage1_class_id,
                "malicious_confidence": p_malicious,
            },


            # Detailed Stage-2 information
            "stage2": (
                {
                    "label": stage2_label,
                    "class_id": int(stage2_class_id),
                    "confidence": p_class,
                }
                if stage2_label is not None
                else None
            ),


            # Final validated XSentinel policy outputs
            "risk": result["risk"],
            "response": result["response"],
        }


    # ---------------------------------------------------------
    # Full inference + explainability
    # ---------------------------------------------------------

    def predict_full(
        self,
        feature_dict: dict[str, float],
        explain: bool = True,
    ) -> dict[str, Any]:
        """
        Full XSentinel analysis.

        When explain=True:

            Stage 1 prediction
            Stage 2 prediction
            SHAP explanation
            LIME explanation
            Risk scoring
            Response policy

        Local SHAP/LIME is more computationally expensive than
        normal prediction, so it is kept separate from predict().
        """

        return predict_flow(
            feature_dict,
            explain=explain,
        )


    # ---------------------------------------------------------
    # Health check
    # ---------------------------------------------------------

    def ready(self) -> bool:
        return self._ready