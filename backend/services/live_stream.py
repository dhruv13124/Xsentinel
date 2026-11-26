"""
XSentinel live network streaming service.

Pipeline:
    en0
      -> packet capture
      -> bidirectional flow
      -> 40 CICIDS-style features
      -> deployed XSentinel inference
      -> conditional SHAP/LIME
      -> risk / response
      -> endpoint identity
      -> dynamic network infrastructure protection
      -> containment safety evaluation
      -> temporary containment lifecycle
      -> macOS PF firewall adapter
      -> verified containment state
      -> automatic containment expiry / PF release
      -> FastAPI WebSocket

IMPORTANT:
    Real firewall enforcement is controlled by the global
    FIREWALL_BLOCKING_ENABLED master switch.

    When the switch is False, the PF adapter operates in
    DRY_RUN mode and performs no firewall modification.

    When the switch is True, a containment record is not
    considered BLOCKED until the PF adapter successfully
    executes the block and verifies the target in the
    XSentinel PF table.
"""

from __future__ import annotations

import asyncio
import uuid

from datetime import datetime
from typing import Any

from services.inference import InferenceEngine

from services.live_capture import (
    LiveFlow,
    LiveFlowTracker,
)

from services.live_features import (
    extract_features,
    validate_features,
)

from services.containment_safety import (
    evaluate_containment,
)

from services.endpoint_identity import (
    identify_flow_endpoints,
)

from services.network_protection import (
    discover_protected_network_state,
)

from services.temporary_block_manager import (
    TemporaryBlockManager,
)

from services.pf_firewall import (
    PFFirewallAdapter,
)


class LiveStreamService:

    def __init__(
        self,
        inference: InferenceEngine,
        interface: str = "en0",
    ) -> None:

        self.inference = inference
        self.interface = interface

        self.loop: (
            asyncio.AbstractEventLoop | None
        ) = None

        self.queue: (
            asyncio.Queue[dict[str, Any]] | None
        ) = None

        self.tracker: (
            LiveFlowTracker | None
        ) = None

        self.running = False

        # ----------------------------------------------------
        # Background temporary-containment expiry task
        # ----------------------------------------------------

        self.expiry_task: (
            asyncio.Task | None
        ) = None

        # ----------------------------------------------------
        # Background network-flow expiry task
        #
        # This periodically finalizes idle captured flows.
        # Without this task, an idle flow may remain pending
        # until another IPv4 packet arrives.
        # ----------------------------------------------------

        self.flow_expiry_task: (
            asyncio.Task | None
        ) = None

        # ----------------------------------------------------
        # Protected network infrastructure
        # ----------------------------------------------------

        self.network_state = None

        self.protected_ips: set[str] = set()

        # ----------------------------------------------------
        # Temporary containment manager
        # ----------------------------------------------------

        self.block_manager = (
            TemporaryBlockManager(
                default_duration_seconds=300
            )
        )

        # ----------------------------------------------------
        # macOS PF firewall adapter
        # ----------------------------------------------------

        self.firewall_adapter = (
            PFFirewallAdapter()
        )

    # ========================================================
    # RELEASE EXPIRED CONTAINMENT
    # ========================================================

    def _release_expired_blocks(
        self,
    ) -> list[dict[str, Any]]:

        expired_blocks = (
            self.block_manager.get_expired_blocks()
        )

        release_results: list[
            dict[str, Any]
        ] = []

        for block in expired_blocks:

            ip_address = block.get(
                "ip_address"
            )

            if not ip_address:
                continue

            real_firewall_block = bool(
                block.get(
                    "firewall_blocked",
                    False,
                )
            )

            # Simulation/non-firewall records must never
            # cause PF operations.
            if not real_firewall_block:
                continue

            try:

                firewall_release = (
                    self.firewall_adapter.execute_release(
                        ip_address
                    )
                )

            except Exception as exc:

                # Fail closed. If release cannot be verified,
                # continue treating the address as blocked.
                firewall_release = {

                    "action":
                        "RELEASE",

                    "target_ip":
                        ip_address,

                    "executed":
                        False,

                    "blocked":
                        True,

                    "reason": (
                        "Automatic PF release failed: "
                        f"{exc}"
                    ),
                }

            lifecycle_result = (
                self.block_manager.finalize_expiry(
                    ip_address=ip_address,
                    firewall_result=firewall_release,
                )
            )

            release_results.append(
                {
                    "block":
                        block,

                    "firewall_release":
                        firewall_release,

                    "lifecycle_result":
                        lifecycle_result,
                }
            )

        return release_results

    # ========================================================
    # TEMPORARY CONTAINMENT EXPIRY LOOP
    # ========================================================

    async def _containment_expiry_loop(
        self,
    ) -> None:

        try:

            while self.running:

                self._release_expired_blocks()

                await asyncio.sleep(1)

        except asyncio.CancelledError:

            pass

    # ========================================================
    # LIVE NETWORK-FLOW EXPIRY LOOP
    # ========================================================

    async def _flow_expiry_loop(
        self,
    ) -> None:
        """
        Periodically finalize idle captured network flows.

        Scapy captures packets in its own background thread.
        This asyncio task independently checks the active flow
        table once per second.

        This means an idle flow can complete even when no new
        packet arrives after the configured idle timeout.
        """

        try:

            while self.running:

                tracker = self.tracker

                if tracker is not None:

                    tracker.handle_expired_flows()

                await asyncio.sleep(1)

        except asyncio.CancelledError:

            pass

    # ========================================================
    # FLOW -> ML -> SAFETY -> CONTAINMENT -> PF
    # ========================================================

    def _process_flow(
        self,
        flow: LiveFlow,
    ) -> dict[str, Any]:

        # ----------------------------------------------------
        # Generate the 40-feature model input
        # ----------------------------------------------------

        features = extract_features(
            flow
        )

        validate_features(
            features
        )

        # ----------------------------------------------------
        # Fast deployed inference
        # ----------------------------------------------------

        result = self.inference.predict(
            features
        )

        predicted_label = result[
            "predicted_label"
        ]

        risk = result[
            "risk"
        ]

        response = result[
            "response"
        ]

        # ----------------------------------------------------
        # Response-policy containment recommendation
        # ----------------------------------------------------

        containment_recommended = bool(
            response.get(
                "containment_recommended",
                False,
            )
        )

        # ----------------------------------------------------
        # Endpoint identity
        # ----------------------------------------------------

        known_local_ip = None

        if self.network_state is not None:

            known_local_ip = (
                self.network_state.local_ipv4
            )

        endpoint_identity = (
            identify_flow_endpoints(
                src_ip=flow.src_ip,
                src_port=flow.src_port,

                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,

                interface=self.interface,

                local_ip=known_local_ip,
            )
        )

        # ----------------------------------------------------
        # Containment target
        # ----------------------------------------------------

        containment_target = (
            endpoint_identity.remote_ip
            if endpoint_identity.resolved
            else None
        )

        # ----------------------------------------------------
        # Safety evaluation
        # ----------------------------------------------------

        containment_decision = (
            evaluate_containment(
                source_ip=containment_target,

                risk_score=float(
                    risk["risk_score"]
                ),

                risk_level=str(
                    risk["risk_level"]
                ),

                containment_recommended=(
                    containment_recommended
                ),

                connection_direction=(
                    endpoint_identity.direction
                ),

                protected_ips=(
                    self.protected_ips
                ),
            )
        )

        # ----------------------------------------------------
        # Temporary containment / PF lifecycle
        # ----------------------------------------------------

        block_result = None
        firewall_plan = None
        lifecycle_result = None

        if (
            containment_decision.allowed
            and containment_target is not None
        ):

            block_result = (
                self.block_manager.create_block(
                    ip_address=containment_target,

                    attack_label=str(
                        predicted_label
                    ),

                    risk_score=float(
                        risk["risk_score"]
                    ),

                    risk_level=str(
                        risk["risk_level"]
                    ),

                    reason=(
                        containment_decision.reason
                    ),
                )
            )

            block_created = bool(
                block_result.get(
                    "created",
                    False,
                )
            )

            block_duplicate = bool(
                block_result.get(
                    "duplicate",
                    False,
                )
            )

            if (
                block_created
                and not block_duplicate
            ):

                firewall_plan = (
                    self.firewall_adapter.execute_block(
                        ip_address=(
                            containment_target
                        ),

                        duration_seconds=(
                            self.block_manager
                            .default_duration_seconds
                        ),
                    )
                )

                adapter_mode = str(
                    firewall_plan.get(
                        "adapter_mode",
                        ""
                    )
                )

                if adapter_mode == "ENFORCE":

                    lifecycle_result = (
                        self.block_manager
                        .record_firewall_result(
                            ip_address=(
                                containment_target
                            ),

                            firewall_result=(
                                firewall_plan
                            ),
                        )
                    )

        # ----------------------------------------------------
        # Conditional explainability
        # ----------------------------------------------------

        explanation = None

        if predicted_label != "Benign":

            full = (
                self.inference.predict_full(
                    features,
                    explain=True,
                )
            )

            explanation = full.get(
                "explanation"
            )

        # ----------------------------------------------------
        # Unique live flow ID
        # ----------------------------------------------------

        flow_uid = (
            "live-"
            + uuid.uuid4().hex[:12]
        )

        # ----------------------------------------------------
        # Extract containment lifecycle information
        # ----------------------------------------------------

        containment_record = None

        block_created = False
        block_duplicate = False

        if block_result is not None:

            containment_record = (
                block_result.get(
                    "block"
                )
            )

            block_created = bool(
                block_result.get(
                    "created",
                    False,
                )
            )

            block_duplicate = bool(
                block_result.get(
                    "duplicate",
                    False,
                )
            )

        # ----------------------------------------------------
        # If PF enforcement updated the record, use final
        # lifecycle state.
        # ----------------------------------------------------

        if lifecycle_result is not None:

            updated_record = (
                lifecycle_result.get(
                    "block"
                )
            )

            if updated_record is not None:

                containment_record = (
                    updated_record
                )

        # ----------------------------------------------------
        # PF adapter state
        # ----------------------------------------------------

        firewall_status = (
            self.firewall_adapter.status()
        )

        # ----------------------------------------------------
        # Actual PF operation result
        # ----------------------------------------------------

        firewall_executed = False
        actually_blocked = False

        if firewall_plan is not None:

            firewall_executed = bool(
                firewall_plan.get(
                    "executed",
                    False,
                )
            )

            actually_blocked = bool(
                firewall_plan.get(
                    "blocked",
                    False,
                )
            )

        # Duplicate containment requests do not issue a new
        # PF operation. Use the existing lifecycle record.
        if (
            block_duplicate
            and containment_record is not None
        ):

            actually_blocked = bool(
                containment_record.get(
                    "firewall_blocked",
                    False,
                )
            )

        # ----------------------------------------------------
        # Runtime containment mode
        # ----------------------------------------------------

        containment_mode = (
            "ENFORCE"
            if firewall_status.get(
                "adapter_mode"
            ) == "ENFORCE"
            else "SIMULATION"
        )

        # ----------------------------------------------------
        # Containment lifecycle state
        # ----------------------------------------------------

        containment_status = None

        if containment_record is not None:

            containment_status = (
                containment_record.get(
                    "status"
                )
            )

        # ----------------------------------------------------
        # Dashboard event
        # ----------------------------------------------------

        return {

            "type":
                "flow",

            "traffic_source":
                "LIVE_NETWORK",

            "interface":
                self.interface,

            "flow_uid":
                flow_uid,

            # ------------------------------------------------
            # Ground truth
            # ------------------------------------------------

            "true_label":
                None,

            "correct":
                None,

            # ------------------------------------------------
            # Final prediction
            # ------------------------------------------------

            "predicted_label":
                predicted_label,

            "confidence":
                result["confidence"],

            "p_malicious":
                result.get(
                    "p_malicious"
                ),

            "p_class":
                result.get(
                    "p_class"
                ),

            # ------------------------------------------------
            # Stage 1 / Stage 2
            # ------------------------------------------------

            "stage1":
                result.get(
                    "stage1"
                ),

            "stage2":
                result.get(
                    "stage2"
                ),

            # ------------------------------------------------
            # Risk
            # ------------------------------------------------

            "risk_score":
                risk["risk_score"],

            "risk_level":
                risk["risk_level"],

            "risk":
                risk,

            # ------------------------------------------------
            # Response
            # ------------------------------------------------

            "response":
                response,

            # ------------------------------------------------
            # Explainability
            # ------------------------------------------------

            "explanation":
                explanation,

            # ------------------------------------------------
            # 40 model features
            # ------------------------------------------------

            "features":
                features,

            # ------------------------------------------------
            # Network metadata
            # ------------------------------------------------

            "meta": {

                "flow_uid":
                    flow_uid,

                "src_ip":
                    flow.src_ip,

                "src_port":
                    flow.src_port,

                "dst_ip":
                    flow.dst_ip,

                "dst_port":
                    flow.dst_port,

                # Endpoint ownership

                "local_ip":
                    endpoint_identity.local_ip,

                "local_port":
                    endpoint_identity.local_port,

                "remote_ip":
                    endpoint_identity.remote_ip,

                "remote_port":
                    endpoint_identity.remote_port,

                "connection_direction":
                    endpoint_identity.direction,

                "endpoint_resolved":
                    endpoint_identity.resolved,

                "endpoint_reason":
                    endpoint_identity.reason,

                # Protocol / timing

                "protocol":
                    flow.protocol,

                "timestamp": (
                    datetime.now()
                    .astimezone()
                    .isoformat()
                ),

                "duration_seconds":
                    flow.duration_seconds,

                # Packet statistics

                "forward_packets":
                    len(
                        flow.forward_packets
                    ),

                "backward_packets":
                    len(
                        flow.backward_packets
                    ),

                "total_packets":
                    len(
                        flow.packets
                    ),

                "completion_reason":
                    getattr(
                        flow,
                        "completion_reason",
                        None,
                    ),
            },

            # ------------------------------------------------
            # Containment
            # ------------------------------------------------

            "containment": {

                "recommended":
                    containment_recommended,

                "eligible":
                    containment_decision.allowed,

                "reason":
                    containment_decision.reason,

                # Target

                "source_ip":
                    containment_decision.source_ip,

                "target_ip":
                    containment_decision.source_ip,

                # Endpoint identity

                "endpoint_resolved":
                    endpoint_identity.resolved,

                "connection_direction":
                    endpoint_identity.direction,

                # Risk

                "risk_score":
                    containment_decision.risk_score,

                "risk_level":
                    containment_decision.risk_level,

                # Infrastructure protection

                "network_protection_enabled":
                    True,

                "protected_ip_count":
                    len(
                        self.protected_ips
                    ),

                # Containment lifecycle

                "block_created":
                    block_created,

                "block_duplicate":
                    block_duplicate,

                "containment_status":
                    containment_status,

                "containment_record":
                    containment_record,

                "lifecycle_result":
                    lifecycle_result,

                # Backward-compatible dashboard fields

                "simulated_block_created":
                    (
                        block_created
                        and containment_mode
                        == "SIMULATION"
                    ),

                "simulated_block_duplicate":
                    (
                        block_duplicate
                        and containment_mode
                        == "SIMULATION"
                    ),

                "simulated_block":
                    (
                        containment_record
                        if containment_mode
                        == "SIMULATION"
                        else None
                    ),

                # PF result

                "firewall_plan":
                    firewall_plan,

                "firewall_adapter_mode":
                    firewall_status[
                        "adapter_mode"
                    ],

                "firewall_master_switch":
                    firewall_status[
                        "master_switch_enabled"
                    ],

                "firewall_execution_allowed":
                    firewall_status[
                        "execution_allowed"
                    ],

                # Actual firewall state

                "mode":
                    containment_mode,

                "blocking_enabled":
                    bool(
                        firewall_status.get(
                            "master_switch_enabled",
                            False,
                        )
                    ),

                "firewall_enabled":
                    bool(
                        firewall_status.get(
                            "pf_enabled",
                            False,
                        )
                    ),

                "firewall_executed":
                    firewall_executed,

                "blocked":
                    actually_blocked,
            },
        }

    # ========================================================
    # CALLBACK FROM PACKET CAPTURE
    # ========================================================

    def _on_flow(
        self,
        flow: LiveFlow,
    ) -> None:

        if (
            not self.running
            or self.loop is None
            or self.queue is None
        ):

            return

        try:

            event = self._process_flow(
                flow
            )

        except Exception as exc:

            event = {

                "type":
                    "error",

                "traffic_source":
                    "LIVE_NETWORK",

                "message": (
                    "Live flow processing failed: "
                    f"{exc}"
                ),
            }

        # Scapy callback may execute outside FastAPI's
        # asyncio event loop.
        self.loop.call_soon_threadsafe(
            self.queue.put_nowait,
            event,
        )

    # ========================================================
    # START LIVE MONITORING
    # ========================================================

    def start(
        self,
        loop: asyncio.AbstractEventLoop,
    ) -> dict[str, Any]:

        if self.running:

            return self.status()

        self.loop = loop
        self.queue = asyncio.Queue()

        # ----------------------------------------------------
        # Discover protected network infrastructure
        # ----------------------------------------------------

        self.network_state = (
            discover_protected_network_state(
                self.interface
            )
        )

        self.protected_ips = set(
            self.network_state.protected_ips
        )

        # ----------------------------------------------------
        # Packet/flow tracker
        # ----------------------------------------------------

        self.tracker = LiveFlowTracker(
            interface=self.interface,
            on_flow=self._on_flow,
        )

        self.running = True

        # ----------------------------------------------------
        # NEW:
        # Start periodic network-flow expiration.
        # ----------------------------------------------------

        self.flow_expiry_task = (
            loop.create_task(
                self._flow_expiry_loop()
            )
        )

        # ----------------------------------------------------
        # Start containment expiry scheduler.
        # ----------------------------------------------------

        self.expiry_task = (
            loop.create_task(
                self._containment_expiry_loop()
            )
        )

        try:

            self.tracker.start()

        except Exception:

            self.running = False

            # Stop network-flow expiry task.
            if self.flow_expiry_task is not None:

                self.flow_expiry_task.cancel()

                self.flow_expiry_task = None

            # Stop containment expiry task.
            if self.expiry_task is not None:

                self.expiry_task.cancel()

                self.expiry_task = None

            self.tracker = None
            self.queue = None

            raise

        return self.status()

    # ========================================================
    # STOP LIVE MONITORING
    # ========================================================

    def stop(
        self,
    ) -> dict[str, Any]:

        # Mark service stopped first so background loops stop
        # scheduling additional work.
        self.running = False

        # ----------------------------------------------------
        # Stop network-flow expiry scheduler
        # ----------------------------------------------------

        if self.flow_expiry_task is not None:

            self.flow_expiry_task.cancel()

            self.flow_expiry_task = None

        # ----------------------------------------------------
        # Stop containment expiry scheduler
        # ----------------------------------------------------

        if self.expiry_task is not None:

            self.expiry_task.cancel()

            self.expiry_task = None

        # ----------------------------------------------------
        # Stop Scapy capture
        # ----------------------------------------------------

        if self.tracker is not None:

            self.tracker.stop()

        self.tracker = None

        # ----------------------------------------------------
        # Final containment expiry check
        # ----------------------------------------------------

        self._release_expired_blocks()

        # ----------------------------------------------------
        # Wake WebSocket waiting on next_event()
        # ----------------------------------------------------

        if (
            self.loop is not None
            and self.queue is not None
        ):

            stop_event = {

                "type":
                    "status",

                "traffic_source":
                    "LIVE_NETWORK",

                "running":
                    False,

                "message":
                    "Live monitoring stopped.",
            }

            try:

                self.loop.call_soon_threadsafe(
                    self.queue.put_nowait,
                    stop_event,
                )

            except RuntimeError:

                pass

        return self.status()

    # ========================================================
    # GET NEXT WEBSOCKET EVENT
    # ========================================================

    async def next_event(
        self,
    ) -> dict[str, Any]:

        if self.queue is None:

            raise RuntimeError(
                "Live monitoring has "
                "not been started."
            )

        return await self.queue.get()

    # ========================================================
    # STATUS
    # ========================================================

    def status(
        self,
    ) -> dict[str, Any]:

        capture_running = False
        active_flows = 0
        packets_seen = 0
        ip_packets_seen = 0
        tcp_packets_seen = 0
        udp_packets_seen = 0

        # ----------------------------------------------------
        # Capture diagnostics
        # ----------------------------------------------------

        if self.tracker is not None:

            active_flows = len(
                self.tracker.flows
            )

            packets_seen = (
                self.tracker.packet_count
            )

            ip_packets_seen = (
                self.tracker.ip_packet_count
            )

            tcp_packets_seen = (
                self.tracker.tcp_packet_count
            )

            udp_packets_seen = (
                self.tracker.udp_packet_count
            )

            if (
                self.tracker.sniffer
                is not None
            ):

                capture_running = bool(
                    self.tracker
                    .sniffer
                    .running
                )

        # ----------------------------------------------------
        # Containment manager
        # ----------------------------------------------------

        block_status = (
            self.block_manager.status()
        )

        # ----------------------------------------------------
        # PF adapter
        # ----------------------------------------------------

        firewall_status = (
            self.firewall_adapter.status()
        )

        # ----------------------------------------------------
        # Background schedulers
        # ----------------------------------------------------

        expiry_scheduler_running = (
            self.expiry_task is not None
            and not self.expiry_task.done()
        )

        flow_expiry_scheduler_running = (
            self.flow_expiry_task is not None
            and not self.flow_expiry_task.done()
        )

        # ----------------------------------------------------
        # Runtime enforcement state
        # ----------------------------------------------------

        master_switch_enabled = bool(
            firewall_status.get(
                "master_switch_enabled",
                False,
            )
        )

        execution_allowed = bool(
            firewall_status.get(
                "execution_allowed",
                False,
            )
        )

        pf_enabled = bool(
            firewall_status.get(
                "pf_enabled",
                False,
            )
        )

        real_enforcement_ready = (
            master_switch_enabled
            and execution_allowed
            and pf_enabled
        )

        runtime_mode = (
            "LIVE_ENFORCEMENT"
            if real_enforcement_ready
            else "OBSERVATION_ONLY"
        )

        # ----------------------------------------------------
        # API status
        # ----------------------------------------------------

        return {

            "running":
                self.running,

            "capture_running":
                capture_running,

            "active_flows":
                active_flows,

            "packets_seen":
                packets_seen,

            "ip_packets_seen":
                ip_packets_seen,

            "tcp_packets_seen":
                tcp_packets_seen,

            "udp_packets_seen":
                udp_packets_seen,

            "interface":
                self.interface,

            "traffic_source":
                "LIVE_NETWORK",

            "mode":
                runtime_mode,

            # New diagnostic
            "flow_expiry_scheduler_running":
                flow_expiry_scheduler_running,

            # ------------------------------------------------
            # Firewall
            # ------------------------------------------------

            "blocking_enabled":
                real_enforcement_ready,

            "firewall_master_switch_enabled":
                master_switch_enabled,

            "firewall_execution_allowed":
                execution_allowed,

            "firewall_pf_enabled":
                pf_enabled,

            "firewall_adapter":
                firewall_status,

            # ------------------------------------------------
            # Safety components
            # ------------------------------------------------

            "containment_safety_enabled":
                True,

            "endpoint_identity_enabled":
                True,

            "network_protection_enabled":
                True,

            "protected_ip_count":
                len(
                    self.protected_ips
                ),

            "protected_network": {

                "local_ipv4": (
                    self.network_state.local_ipv4
                    if self.network_state is not None
                    else None
                ),

                "default_gateway": (
                    self.network_state.default_gateway
                    if self.network_state is not None
                    else None
                ),

                "dns_servers": (
                    list(
                        self.network_state.dns_servers
                    )
                    if self.network_state is not None
                    else []
                ),
            },

            # ------------------------------------------------
            # Temporary containment
            # ------------------------------------------------

            "temporary_containment": {

                "enabled":
                    True,

                "mode":
                    block_status[
                        "mode"
                    ],

                "firewall_enabled":
                    pf_enabled,

                "firewall_master_switch":
                    master_switch_enabled,

                "real_enforcement_ready":
                    real_enforcement_ready,

                "default_duration_seconds":
                    block_status[
                        "default_duration_seconds"
                    ],

                "active_block_count":
                    block_status[
                        "active_block_count"
                    ],

                "real_block_count":
                    block_status.get(
                        "real_block_count",
                        0,
                    ),

                "simulation_block_count":
                    block_status.get(
                        "simulation_block_count",
                        0,
                    ),

                "pending_block_count":
                    block_status.get(
                        "pending_block_count",
                        0,
                    ),

                "expiry_pending_count":
                    block_status.get(
                        "expiry_pending_count",
                        0,
                    ),

                "release_failed_count":
                    block_status.get(
                        "release_failed_count",
                        0,
                    ),

                "history_count":
                    block_status[
                        "history_count"
                    ],

                "expiry_scheduler_running":
                    expiry_scheduler_running,

                "flow_expiry_scheduler_running":
                    flow_expiry_scheduler_running,
            },
        }