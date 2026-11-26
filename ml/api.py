"""
XSentinel FastAPI Backend

Connects the XSentinel ML runtime engine to the SOC dashboard.

Endpoints:

GET  /
GET  /health
GET  /model-info
GET  /features
POST /predict
POST /predict/explain
GET  /demo/benign
GET  /demo/malicious

No model training occurs here.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from predict_flow import (
    FEATURES,
    STAGE1_NAME,
    STAGE2_NAME,
    background_df,
    predict_flow,
)


# ============================================================
# APPLICATION
# ============================================================

app = FastAPI(
    title="XSentinel API",
    description=(
        "Explainable AI-Driven Intrusion Detection "
        "and Automated Response Backend"
    ),
    version="1.0.0",
)


# ============================================================
# CORS
# ============================================================

# Useful when the SOC dashboard runs on another local port.
# For the development/demo environment we allow all origins.
# This can be restricted later.

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# REQUEST MODEL
# ============================================================

class FlowRequest(BaseModel):

    features: dict[str, float] = Field(
        ...,
        description=(
            "Dictionary containing the "
            "40 XSentinel flow features."
        ),
    )


# ============================================================
# HELPERS
# ============================================================

def utc_timestamp() -> str:

    return datetime.now(
        timezone.utc
    ).isoformat()


def add_metadata(
    result: dict[str, Any],
    source: str,
) -> dict[str, Any]:

    return {
        "system": "XSentinel",
        "timestamp": utc_timestamp(),
        "source": source,
        **result,
    }


def find_demo_flow(
    malicious: bool,
):

    if "class" not in background_df.columns:

        raise RuntimeError(
            "Background sample does not "
            "contain the class column."
        )

    if malicious:

        rows = background_df[
            background_df["class"]
            != "Benign"
        ]

    else:

        rows = background_df[
            background_df["class"]
            == "Benign"
        ]

    if len(rows) == 0:

        raise RuntimeError(
            "No suitable demonstration "
            "flow was found."
        )

    return rows.iloc[0]


def demo_response(
    row: pd.Series,
    explain: bool,
):

    result = predict_flow(
        row,
        explain=explain,
    )

    metadata = {
        "flow_uid": (
            int(row["flow_uid"])
            if "flow_uid" in row.index
            else None
        ),
        "known_class": (
            str(row["class"])
            if "class" in row.index
            else None
        ),
    }

    return {
        "system": "XSentinel",
        "timestamp": utc_timestamp(),
        "source": "demo_background_sample",
        "demo": metadata,
        **result,
    }


# ============================================================
# ROOT
# ============================================================

@app.get("/")
def root():

    return {
        "system": "XSentinel",
        "status": "online",
        "message": (
            "XSentinel intrusion detection "
            "API is running."
        ),
        "docs": "/docs",
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "system": "XSentinel",
        "stage1_model": STAGE1_NAME,
        "stage2_model": STAGE2_NAME,
        "features": len(FEATURES),
        "timestamp": utc_timestamp(),
    }


# ============================================================
# MODEL INFORMATION
# ============================================================

@app.get("/model-info")
def model_info():

    return {
        "architecture": (
            "Hierarchical two-stage "
            "intrusion detection"
        ),
        "stage1": {
            "model": STAGE1_NAME,
            "task": (
                "Benign vs Malicious"
            ),
        },
        "stage2": {
            "model": STAGE2_NAME,
            "task": (
                "Attack-family classification"
            ),
        },
        "feature_count": len(FEATURES),
        "explainability": [
            "SHAP",
            "LIME",
        ],
        "risk_engine": True,
        "response_engine": True,
        "response_mode": "SIMULATION",
    }


# ============================================================
# FEATURE SCHEMA
# ============================================================

@app.get("/features")
def feature_schema():

    return {
        "feature_count": len(FEATURES),
        "features": FEATURES,
    }


# ============================================================
# FAST PREDICTION
# ============================================================

@app.post("/predict")
def predict(
    request: FlowRequest,
):

    try:

        result = predict_flow(
            request.features,
            explain=False,
        )

        return add_metadata(
            result,
            source="api",
        )

    except (
        ValueError,
        TypeError,
    ) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Prediction failed: "
                f"{exc}"
            ),
        ) from exc


# ============================================================
# PREDICTION + SHAP/LIME
# ============================================================

@app.post("/predict/explain")
def predict_with_explanation(
    request: FlowRequest,
):

    try:

        result = predict_flow(
            request.features,
            explain=True,
        )

        return add_metadata(
            result,
            source="api",
        )

    except (
        ValueError,
        TypeError,
    ) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Prediction/explanation "
                f"failed: {exc}"
            ),
        ) from exc


# ============================================================
# BENIGN DEMONSTRATION
# ============================================================

@app.get("/demo/benign")
def demo_benign():

    try:

        row = find_demo_flow(
            malicious=False
        )

        return demo_response(
            row,
            explain=False,
        )

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        ) from exc


# ============================================================
# MALICIOUS DEMONSTRATION
# ============================================================

@app.get("/demo/malicious")
def demo_malicious():

    try:

        row = find_demo_flow(
            malicious=True
        )

        return demo_response(
            row,
            explain=True,
        )

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        ) from exc


# ============================================================
# START MESSAGE
# ============================================================

@app.on_event("startup")
def startup_message():

    print()
    print(
        "=" * 60
    )

    print(
        "XSENTINEL API STARTED"
    )

    print(
        f"Stage 1: "
        f"{STAGE1_NAME.upper()}"
    )

    print(
        f"Stage 2: "
        f"{STAGE2_NAME.upper()}"
    )

    print(
        f"Features: "
        f"{len(FEATURES)}"
    )

    print(
        "Response mode: SIMULATION"
    )

    print(
        "=" * 60
    )

    print()