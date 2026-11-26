from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import db
from config import MODEL_VERSION

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"

if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from response_engine import determine_response
from services.risk import compute_risk
from services.containment import (
    determine_remote_ip,
    get_local_ipv4_addresses,
)


def handle_detection(
    flow_uid: str,
    meta: dict[str, Any],
    predicted_label: str,
    confidence: float,
    true_label: str | None = None,
    p_malicious: float | None = None,
    p_class: float | None = None,
    flow_id_orig: str | None = None,
    config_hash: str | None = None,
    simulated_block: bool = True,
) -> dict[str, Any]:

    # ========================================================
    # RISK ASSESSMENT
    # ========================================================

    risk = compute_risk(
        predicted_label,
        p_malicious,
        p_class,
    )

    response = determine_response(risk)

    risk_score = float(risk["risk_score"])
    risk_level = str(risk["risk_level"])

    action_taken = str(response["action"])

    correct = (
        None
        if true_label is None
        else predicted_label == true_label
    )

    # ========================================================
    # FLOW RECORD
    # ========================================================

    flow_row = {
        "flow_uid": flow_uid,
        "flow_id_orig": (
            flow_id_orig
            or meta.get("flow_id_orig")
            or meta.get("flow_uid")
        ),
        "src_ip": meta.get("src_ip"),
        "dst_ip": meta.get("dst_ip"),
        "src_port": meta.get("src_port"),
        "dst_port": meta.get("dst_port"),
        "timestamp": meta.get("timestamp"),
        "true_label": true_label,
        "p_malicious": p_malicious,
        "stage1_threshold": None,
        "predicted_class": predicted_label,
        "p_class": p_class,
        "correct": correct,
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "action_taken": action_taken,
        "model_version": MODEL_VERSION,
        "config_hash": config_hash,
    }

    db.insert_flow(flow_row)

    incident_id = None

    # ========================================================
    # DEFAULT CONTAINMENT STATE
    # ========================================================

    containment = {
        "status": "NOT_REQUIRED",
        "eligible": False,
        "target_ip": None,
        "reason": "Containment not required for this detection",
    }

    # ========================================================
    # MALICIOUS DETECTION
    # ========================================================

    if predicted_label != "Benign":

        incident_id = db.insert_incident(
            flow_uid,
            predicted_label,
            severity=risk_score / 100.0,
            risk_score=risk_score,
            details={
                "meta": meta,
                "confidence": confidence,
                "risk": risk,
                "response": response,
            },
        )

        # ----------------------------------------------------
        # SOC NOTIFICATION
        # ----------------------------------------------------

        if risk_level in {
            "HIGH",
            "VERY HIGH",
            "CRITICAL",
        }:

            db.add_notification(
                f"Threat detected: {predicted_label}",
                (
                    f"Flow {flow_uid} from "
                    f"{meta.get('src_ip')} - "
                    f"risk {risk_score:.1f}/100"
                ),
                level=(
                    "critical"
                    if risk_level == "CRITICAL"
                    else "warning"
                ),
            )

        # ====================================================
        # CONTAINMENT SAFETY EVALUATION
        # ====================================================

        if response.get("containment_recommended"):

            local_ips = get_local_ipv4_addresses()

            target = determine_remote_ip(
                src_ip=meta.get("src_ip"),
                dst_ip=meta.get("dst_ip"),
                local_ips=local_ips,
            )

            containment = {
                "status": target.status,
                "eligible": target.success,
                "target_ip": target.ip,
                "reason": target.reason,
            }

            # ================================================
            # SIMULATED CONTAINMENT
            # ================================================

            if (
                target.success
                and simulated_block
                and target.ip
            ):

                db.block_ip(
                    target.ip,
                    (
                        "Simulated containment recommendation: "
                        f"{predicted_label}"
                    ),
                    simulated=True,
                )

                containment["status"] = "SIMULATED_BLOCK"
                containment["reason"] = (
                    "Eligible remote IP recorded as a "
                    "simulated containment action"
                )

    # ========================================================
    # RESULT
    # ========================================================

    return {
        **flow_row,
        "risk": risk,
        "response": response,
        "incident_id": incident_id,
        "containment": containment,
    }