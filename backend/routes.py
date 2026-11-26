from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import (
    APIRouter,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field

import db
from config import ML_ART, STREAM_INTERVAL_MS

from services.live_stream import LiveStreamService
from services.explainer import ExplainerService
from services.inference import InferenceEngine
from services.response import handle_detection
from services.risk import compute_risk
from services.stream import TestFlowReplayer


router = APIRouter()


# ============================================================
# SERVICE REFERENCES
# ============================================================

inference: InferenceEngine | None = None
explainer: ExplainerService | None = None
replayer: TestFlowReplayer | None = None
live_stream: LiveStreamService | None = None


def bind_engines(
    inf: InferenceEngine,
    exp: ExplainerService,
    rep: TestFlowReplayer,
    live: LiveStreamService,
) -> None:

    global inference
    global explainer
    global replayer
    global live_stream

    inference = inf
    explainer = exp
    replayer = rep
    live_stream = live


# ============================================================
# REQUEST MODELS
# ============================================================


class PredictRequest(BaseModel):

    features: dict[str, float] = Field(
        default_factory=dict
    )

    flow_uid: str | None = None

    meta: dict[str, Any] | None = None

    true_label: str | None = None


class ExplainRequest(BaseModel):

    features: dict[str, float] = Field(
        default_factory=dict
    )


class SimulateRequest(BaseModel):

    attack_class: str | None = None

    limit: int = 20

    use_live_inference: bool = True


class ContainmentReleaseRequest(BaseModel):

    reason: str = (
        "Manual release by administrator."
    )


# ============================================================
# HEALTH
# ============================================================


@router.get("/health")
def health():

    return {

        "ok":
            True,

        "models_loaded": (
            inference.ready()
            if inference
            else False
        ),

        "replay_available": (
            replayer.available()
            if replayer
            else False
        ),

        "live_monitoring": (
            live_stream.status()
            if live_stream
            else None
        ),
    }


# ============================================================
# PREDICTION
# ============================================================


@router.post("/predict")
def predict(
    body: PredictRequest,
):

    if (
        not inference
        or not inference.ready()
    ):

        raise HTTPException(
            status_code=503,
            detail=(
                "Models not loaded. "
                "Run ML pipeline first."
            ),
        )

    result = inference.predict(
        body.features
    )

    risk = result["risk"]

    payload = {

        **result,

        "risk_score":
            risk["risk_score"],

        "risk_level":
            risk["risk_level"],
    }

    if (
        body.flow_uid
        and body.meta
    ):

        logged = handle_detection(
            body.flow_uid,
            body.meta,
            result["predicted_label"],
            result["confidence"],
            true_label=body.true_label,
            p_malicious=result.get(
                "p_malicious"
            ),
            p_class=result.get(
                "p_class"
            ),
        )

        payload["logged"] = logged

    return payload


# ============================================================
# EXPLAINABILITY
# ============================================================


@router.post("/explain")
def explain(
    body: ExplainRequest,
):

    if not explainer:

        raise HTTPException(
            status_code=503,
            detail="Explainer not loaded",
        )

    return explainer.explain_flow(
        body.features
    )


@router.get("/explain/{flow_uid}")
def explain_by_flow_uid(
    flow_uid: str,
):

    if not explainer:

        raise HTTPException(
            status_code=503,
            detail="Explainer not loaded",
        )

    if (
        not replayer
        or not replayer.available()
    ):

        raise HTTPException(
            status_code=503,
            detail="Replay data unavailable",
        )

    flow = replayer.get_flow(
        flow_uid
    )

    if flow is None:

        raise HTTPException(
            status_code=404,
            detail="flow_uid not found",
        )

    return {

        "flow_uid":
            flow_uid,

        "true_label":
            flow["true_label"],

        "predicted_label":
            flow.get(
                "predicted_label"
            ),

        **explainer.explain_flow(
            flow["features"]
        ),
    }


# ============================================================
# INCIDENTS
# ============================================================


@router.get("/incidents")
def incidents(
    limit: int = 100,
):

    return {
        "incidents":
            db.list_incidents(
                limit
            )
    }


# ============================================================
# LEGACY FIREWALL DATABASE ROUTES
#
# IMPORTANT:
#
# These routes represent records stored in the old blocked_ips
# database table.
#
# They DO NOT prove that macOS PF contains an actual rule.
#
# The new live containment system uses:
#
#     TemporaryBlockManager
#     containment_audit
#
# Real firewall enforcement remains disabled.
# ============================================================


@router.get("/firewall")
def firewall():

    return {
        "blocked_ips":
            db.list_blocked_ips()
    }


@router.delete("/firewall/{ip}")
def unblock(
    ip: str,
):

    with db.get_db() as conn:

        conn.execute(
            (
                "DELETE FROM blocked_ips "
                "WHERE ip = ?"
            ),
            (ip,),
        )

    return {
        "removed":
            ip
    }


# ============================================================
# METRICS
# ============================================================


@router.get("/metrics")
def metrics():

    path = (
        ML_ART
        / "metrics.json"
    )

    if not path.exists():

        return {
            "validation": None,
            "test": None,
        }

    return json.loads(
        path.read_text()
    )


# ============================================================
# RECENT FLOWS
# ============================================================


@router.get("/flows/recent")
def recent_flows(
    limit: int = 50,
):

    return {
        "flows":
            db.recent_flows(
                limit
            )
    }


# ============================================================
# NOTIFICATIONS
# ============================================================


@router.get("/notifications")
def notifications(
    limit: int = 50,
):

    return {
        "notifications":
            db.list_notifications(
                limit
            )
    }


# ============================================================
# HELD-OUT DATASET SIMULATION
# ============================================================


@router.post("/simulate")
def simulate(
    body: SimulateRequest,
):

    if (
        not replayer
        or not replayer.available()
    ):

        raise HTTPException(
            status_code=503,
            detail=(
                "Test replay not available. "
                "Run preprocess + evaluate."
            ),
        )

    flows = replayer.iter_flows(
        attack_class=body.attack_class,
        limit=body.limit,
    )

    results = []

    for flow in flows:

        pred_label = flow.get(
            "predicted_label"
        )

        conf = 0.8

        p_malicious = None
        p_class = None

        if (
            body.use_live_inference
            and inference
            and inference.ready()
        ):

            prediction = (
                inference.predict(
                    flow["features"]
                )
            )

            pred_label = (
                prediction[
                    "predicted_label"
                ]
            )

            conf = (
                prediction[
                    "confidence"
                ]
            )

            p_malicious = (
                prediction.get(
                    "p_malicious"
                )
            )

            p_class = (
                prediction.get(
                    "p_class"
                )
            )

        elif pred_label is None:

            pred_label = "Benign"

        else:

            p_class = conf

        logged = handle_detection(
            flow["flow_uid"],
            flow["meta"],
            pred_label,
            conf,
            true_label=(
                flow["true_label"]
            ),
            p_malicious=(
                p_malicious
            ),
            p_class=(
                p_class
            ),
            simulated_block=False,
        )

        results.append(
            {
                **flow,
                "detection": logged,
            }
        )

    return {

        "simulated":
            len(results),

        "results":
            results,
    }


@router.get("/simulate/classes")
def simulate_classes():

    if not replayer:

        return {
            "classes": []
        }

    return {
        "classes":
            replayer.classes()
    }


# ============================================================
# TEMPORARY CONTAINMENT
#
# CURRENT MODE:
#     SIMULATION ONLY
#
# The live containment pipeline performs:
#
#     ML prediction
#         ->
#     risk / response
#         ->
#     endpoint identity
#         ->
#     containment safety
#         ->
#     TemporaryBlockManager
#         ->
#     SQLite containment audit
#
# IMPORTANT:
#
# These routes DO NOT:
#
#     - execute pfctl
#     - modify macOS PF
#     - create operating-system firewall rules
#     - actually block network traffic
#
# FIREWALL_BLOCKING_ENABLED remains the master firewall switch.
# ============================================================


# ============================================================
# CONTAINMENT STATUS
# ============================================================


@router.get("/containment/status")
def containment_status():

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )

    manager_status = (
        live_stream
        .block_manager
        .status()
    )


    # --------------------------------------------------------
    # Durable SQLite audit history.
    #
    # This survives backend restarts.
    #
    # NOTE:
    # Audit event count is not the same as unique block count.
    #
    # One block can generate:
    #
    #     BLOCKED_SIMULATION
    #     DUPLICATE
    #     RELEASED
    #
    # Therefore these are called audit events.
    # --------------------------------------------------------

    durable_history = (
        db.list_containment_audit(
            limit=1000
        )
    )


    return {

        "enabled":
            True,

        "mode":
            manager_status[
                "mode"
            ],

        # ----------------------------------------------------
        # Real firewall state
        # ----------------------------------------------------

        "blocking_enabled":
            False,

        "firewall_enabled":
            manager_status[
                "firewall_enabled"
            ],

        "firewall_master_switch":
            manager_status[
                "firewall_master_switch"
            ],


        # ----------------------------------------------------
        # Temporary containment configuration
        # ----------------------------------------------------

        "default_duration_seconds":
            manager_status[
                "default_duration_seconds"
            ],


        # ----------------------------------------------------
        # Current active records
        # ----------------------------------------------------

        "active_block_count":
            manager_status[
                "active_block_count"
            ],


        # ----------------------------------------------------
        # Current Python-process history
        #
        # This resets when the backend restarts.
        # ----------------------------------------------------

        "process_history_count":
            manager_status[
                "history_count"
            ],


        # ----------------------------------------------------
        # Durable SQLite audit events
        #
        # These survive backend restarts.
        # ----------------------------------------------------

        "audit_event_count":
            len(
                durable_history
            ),

        "audit_persistent":
            True,
    }


# ============================================================
# ACTIVE TEMPORARY CONTAINMENT RECORDS
# ============================================================


@router.get("/containment/active")
def containment_active():

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )

    blocks = (
        live_stream
        .block_manager
        .active_blocks()
    )

    return {

        "mode":
            "SIMULATION",

        "blocking_enabled":
            False,

        "firewall_enabled":
            False,

        "count":
            len(
                blocks
            ),

        "blocks":
            blocks,
    }


# ============================================================
# DURABLE CONTAINMENT HISTORY
# ============================================================


@router.get("/containment/history")
def containment_history(
    limit: int = 200,
):

    # --------------------------------------------------------
    # This endpoint intentionally reads SQLite instead of
    # TemporaryBlockManager._history.
    #
    # Therefore containment history survives backend restarts.
    # --------------------------------------------------------

    history = (
        db.list_containment_audit(
            limit=limit
        )
    )


    return {

        "mode":
            "SIMULATION",

        "blocking_enabled":
            False,

        "firewall_enabled":
            False,

        "durable":
            True,

        "count":
            len(
                history
            ),

        "history":
            history,
    }


# ============================================================
# MANUAL TEMPORARY CONTAINMENT RELEASE
# ============================================================


@router.delete(
    "/containment/active/{ip_address}"
)
def containment_release(
    ip_address: str,
    body: ContainmentReleaseRequest | None = None,
):

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )


    reason = (
        body.reason
        if body is not None
        else (
            "Manual release "
            "by administrator."
        )
    )


    try:

        result = (
            live_stream
            .block_manager
            .release_block(
                ip_address=ip_address,
                reason=reason,
            )
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(
                exc
            ),
        )


    if not result["released"]:

        raise HTTPException(
            status_code=404,
            detail=result[
                "message"
            ],
        )


    return {

        "mode":
            "SIMULATION",

        "blocking_enabled":
            False,

        "firewall_enabled":
            False,

        **result,
    }


# ============================================================
# LIVE NETWORK MONITORING
# ============================================================


@router.get("/live/status")
def live_status():

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )

    return live_stream.status()


@router.post("/live/start")
async def live_start():

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )


    try:

        loop = (
            asyncio.get_running_loop()
        )

        return live_stream.start(
            loop
        )


    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to start "
                "live monitoring: "
                f"{exc}"
            ),
        )


@router.post("/live/stop")
def live_stop():

    if not live_stream:

        raise HTTPException(
            status_code=503,
            detail=(
                "Live stream service "
                "unavailable"
            ),
        )


    try:

        return live_stream.stop()


    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to stop "
                "live monitoring: "
                f"{exc}"
            ),
        )


# ============================================================
# LIVE NETWORK WEBSOCKET
# ============================================================


@router.websocket("/ws/live")
async def ws_live(
    websocket: WebSocket,
):

    await websocket.accept()


    if not live_stream:

        await websocket.send_json(
            {
                "type":
                    "error",

                "message":
                    (
                        "Live stream service "
                        "unavailable"
                    ),
            }
        )

        await websocket.close()

        return


    if not live_stream.running:

        await websocket.send_json(
            {
                "type":
                    "error",

                "message":
                    (
                        "Live monitoring is "
                        "not running. "
                        "Call POST /live/start "
                        "first."
                    ),
            }
        )

        await websocket.close()

        return


    # --------------------------------------------------------
    # Tell the frontend which stream it connected to.
    # --------------------------------------------------------

    await websocket.send_json(
        {
            "type":
                "status",

            "traffic_source":
                "LIVE_NETWORK",

            "interface":
                live_stream.interface,

            "running":
                True,

            "mode":
                "OBSERVATION_ONLY",

            "blocking_enabled":
                False,

            "firewall_enabled":
                False,

            "temporary_containment_mode":
                "SIMULATION",
        }
    )


    try:

        while live_stream.running:

            event = (
                await live_stream.next_event()
            )

            await websocket.send_json(
                event
            )


    except WebSocketDisconnect:

        # Browser disconnecting does NOT stop monitoring.
        #
        # Capture lifecycle is controlled only through:
        #
        # POST /live/start
        # POST /live/stop

        pass


    except Exception as exc:

        try:

            await websocket.send_json(
                {
                    "type":
                        "error",

                    "message":
                        str(
                            exc
                        ),
                }
            )

        except Exception:

            pass


# ============================================================
# HELD-OUT REPLAY WEBSOCKET
# ============================================================


@router.websocket("/ws/stream")
async def ws_stream(
    websocket: WebSocket,
    attack_class: str | None = None,
    limit: int = 30,
):

    await websocket.accept()


    if (
        not replayer
        or not replayer.available()
    ):

        await websocket.send_json(
            {
                "type":
                    "error",

                "message":
                    "Replay unavailable",
            }
        )

        await websocket.close()

        return


    interval = (
        STREAM_INTERVAL_MS
        / 1000.0
    )


    try:

        async for item in (
            replayer.async_replay(
                attack_class,
                interval,
                limit,
            )
        ):

            pred = item.get(
                "predicted_label"
            )

            conf = 0.8

            p_malicious = None
            p_class = None


            # ------------------------------------------------
            # Run deployed XSentinel inference
            # ------------------------------------------------

            if (
                inference
                and inference.ready()
            ):

                prediction = (
                    inference.predict(
                        item["features"]
                    )
                )

                pred = (
                    prediction[
                        "predicted_label"
                    ]
                )

                conf = (
                    prediction[
                        "confidence"
                    ]
                )

                p_malicious = (
                    prediction.get(
                        "p_malicious"
                    )
                )

                p_class = (
                    prediction.get(
                        "p_class"
                    )
                )


            else:

                if pred is None:

                    pred = "Benign"

                if pred != "Benign":

                    p_class = conf


            # ------------------------------------------------
            # Risk
            # ------------------------------------------------

            risk = compute_risk(
                pred or "Benign",
                p_malicious,
                p_class,
            )


            correct = (
                pred
                == item["true_label"]
                if pred
                else None
            )


            # ------------------------------------------------
            # Send replay flow
            #
            # IMPORTANT:
            #
            # Replay traffic is NEVER sent through the live
            # containment manager because it does not provide
            # trustworthy live endpoint ownership metadata.
            #
            # Therefore replay traffic can NEVER create a real
            # containment target.
            # ------------------------------------------------

            await websocket.send_json(
                {
                    "type":
                        "flow",

                    "traffic_source":
                        "HELD_OUT_REPLAY",

                    "flow_uid":
                        item[
                            "flow_uid"
                        ],

                    "true_label":
                        item[
                            "true_label"
                        ],

                    "predicted_label":
                        pred,

                    "correct":
                        correct,

                    "confidence":
                        conf,

                    "risk_score":
                        risk[
                            "risk_score"
                        ],

                    "risk_level":
                        risk[
                            "risk_level"
                        ],

                    "meta":
                        item[
                            "meta"
                        ],

                    "features":
                        item[
                            "features"
                        ],

                    "containment": {

                        "recommended":
                            False,

                        "eligible":
                            False,

                        "reason":
                            (
                                "Held-out replay is "
                                "evaluation traffic and "
                                "is not eligible for "
                                "live containment."
                            ),

                        "mode":
                            "SIMULATION",

                        "blocking_enabled":
                            False,

                        "firewall_enabled":
                            False,

                        "blocked":
                            False,
                    },
                }
            )


        await websocket.send_json(
            {
                "type":
                    "done",

                "traffic_source":
                    "HELD_OUT_REPLAY",
            }
        )


    except WebSocketDisconnect:

        pass