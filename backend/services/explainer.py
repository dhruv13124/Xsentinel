from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from predict_flow import predict_flow


class ExplainerService:
    """
    Adapter between the FastAPI backend and the validated
    XSentinel SHAP/LIME explanation pipeline.
    """

    def __init__(self) -> None:
        self._ready = True

    def explain_flow(
        self,
        feature_dict: dict[str, float],
        top_k: int = 10,
    ) -> dict[str, Any]:

        # predict_flow already performs:
        # Stage 1 prediction
        # Stage 2 prediction when malicious
        # SHAP
        # LIME
        # risk scoring
        # response selection
        result = predict_flow(feature_dict, explain=True)

        prediction = result["prediction"]
        explanation = result.get("explanation")

        return {
            "predicted_label": prediction["final_class"],
            "stage1": prediction["stage1"],
            "stage2": prediction.get("stage2"),
            "explanation": explanation,
            "risk": result["risk"],
            "response": result["response"],
        }

    def ready(self) -> bool:
        return self._ready