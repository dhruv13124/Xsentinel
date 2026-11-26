"""
XSentinel temporary containment manager.

This module manages temporary containment lifecycle records.

Operating modes:

SIMULATION:
    FIREWALL_BLOCKING_ENABLED = False
    Temporary containment records are created without changing
    the operating-system firewall.

ENFORCE:
    FIREWALL_BLOCKING_ENABLED = True
    Records may be promoted to real BLOCKED state after the
    PF firewall adapter confirms that the target IP was
    successfully inserted into the XSentinel PF table.

IMPORTANT:
    This manager does NOT directly execute pfctl.

    Real firewall operations are performed by
    PFFirewallAdapter. This manager records and audits the
    resulting containment state.

Real-block expiry is two-phase:

    BLOCKED
        -> TTL reached
        -> EXPIRY_PENDING
        -> PF release attempted
            -> verified removed -> EXPIRED
            -> failure/still blocked -> RELEASE_FAILED

Simulation blocks do not require firewall cleanup and may
transition directly to EXPIRED.

Responsibilities:
    - create temporary containment records
    - distinguish simulation and enforcement modes
    - prevent duplicate active containment records
    - record successful/failed firewall enforcement
    - safely manage two-phase expiry
    - manually release blocks
    - maintain in-memory history
    - persist containment lifecycle events to SQLite
"""

from __future__ import annotations

import ipaddress
import threading
import uuid

from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Any

from config import (
    FIREWALL_BLOCKING_ENABLED,
    TEMPORARY_BLOCK_DURATION_SECONDS,
)

from db import insert_containment_audit


DEFAULT_BLOCK_DURATION_SECONDS = (
    TEMPORARY_BLOCK_DURATION_SECONDS
)


# ============================================================
# TEMPORARY BLOCK RECORD
# ============================================================

@dataclass
class TemporaryBlock:

    block_id: str
    ip_address: str
    attack_label: str
    risk_score: float
    risk_level: str
    reason: str

    created_at: datetime
    expires_at: datetime

    status: str
    mode: str

    firewall_executed: bool = False
    firewall_blocked: bool = False

    released_at: datetime | None = None
    release_reason: str | None = None

    firewall_reason: str | None = None

    def to_dict(
        self,
    ) -> dict[str, Any]:

        data = asdict(self)

        data["created_at"] = (
            self.created_at.isoformat()
        )

        data["expires_at"] = (
            self.expires_at.isoformat()
        )

        data["released_at"] = (
            self.released_at.isoformat()
            if self.released_at is not None
            else None
        )

        return data


# ============================================================
# TEMPORARY BLOCK MANAGER
# ============================================================

class TemporaryBlockManager:

    def __init__(
        self,
        default_duration_seconds: int = (
            DEFAULT_BLOCK_DURATION_SECONDS
        ),
    ) -> None:

        if default_duration_seconds <= 0:
            raise ValueError(
                "Block duration must be greater than zero."
            )

        self.default_duration_seconds = (
            default_duration_seconds
        )

        # IP -> active containment record
        self._active_blocks: dict[
            str,
            TemporaryBlock,
        ] = {}

        # Current-process history
        self._history: list[
            TemporaryBlock
        ] = []

        # Protect shared lifecycle state.
        self._lock = threading.RLock()

    # ========================================================
    # MODE
    # ========================================================

    @property
    def mode(
        self,
    ) -> str:

        return (
            "ENFORCE"
            if FIREWALL_BLOCKING_ENABLED
            else "SIMULATION"
        )

    # ========================================================
    # DATABASE AUDIT
    # ========================================================

    def _write_audit(
        self,
        *,
        block: TemporaryBlock,
        event_type: str,
        details: dict[str, Any] | None = None,
    ) -> None:

        insert_containment_audit(
            block_id=block.block_id,
            ip_address=block.ip_address,
            attack_label=block.attack_label,
            risk_score=block.risk_score,
            risk_level=block.risk_level,
            event_type=event_type,
            reason=block.reason,
            mode=block.mode,

            firewall_enabled=(
                FIREWALL_BLOCKING_ENABLED
            ),

            blocked=(
                block.firewall_blocked
            ),

            created_at=(
                block.created_at.isoformat()
            ),

            expires_at=(
                block.expires_at.isoformat()
            ),

            released_at=(
                block.released_at.isoformat()
                if block.released_at is not None
                else None
            ),

            release_reason=(
                block.release_reason
            ),

            details=(
                details or {}
            ),
        )

    # ========================================================
    # IP VALIDATION
    # ========================================================

    @staticmethod
    def _validate_ip(
        ip_address: str,
    ) -> str:

        if not ip_address:
            raise ValueError(
                "IP address is required."
            )

        try:
            parsed = ipaddress.ip_address(
                ip_address
            )

        except ValueError as exc:
            raise ValueError(
                f"Invalid IP address: {ip_address}"
            ) from exc

        return str(parsed)

    # ========================================================
    # INTERNAL EXPIRY DISCOVERY
    # ========================================================

    def _discover_expired_locked(
        self,
        now: datetime,
    ) -> list[TemporaryBlock]:
        """
        Discover blocks whose TTL has elapsed.

        Simulation blocks are finalized immediately.

        Verified real firewall blocks transition to
        EXPIRY_PENDING and remain in _active_blocks until
        PF removal is verified.

        RELEASE_FAILED real blocks also remain active and
        are returned again so that the caller may retry the
        firewall release.

        This prevents XSentinel from forgetting about a real
        firewall rule before it has actually been removed.
        """

        expired_or_pending: list[
            TemporaryBlock
        ] = []

        for ip_address, block in list(
            self._active_blocks.items()
        ):

            if now < block.expires_at:
                continue

            # ------------------------------------------------
            # Verified real firewall block.
            #
            # Keep it active until PF removal is verified.
            # ------------------------------------------------

            if block.firewall_blocked:

                if block.status not in (
                    "EXPIRY_PENDING",
                    "RELEASE_FAILED",
                ):

                    block.status = (
                        "EXPIRY_PENDING"
                    )

                    block.release_reason = (
                        "Temporary containment duration "
                        "expired. Firewall release pending."
                    )

                    self._write_audit(
                        block=block,

                        event_type=(
                            "EXPIRY_PENDING"
                        ),

                        details={
                            "automatic":
                                True,

                            "simulation":
                                False,

                            "firewall_release_required":
                                True,

                            "firewall_blocked":
                                True,
                        },
                    )

                expired_or_pending.append(
                    block
                )

                continue

            # ------------------------------------------------
            # No verified real firewall rule exists.
            #
            # Simulation/non-firewall records can expire
            # immediately.
            # ------------------------------------------------

            block.status = (
                "EXPIRED"
            )

            block.released_at = (
                now
            )

            block.release_reason = (
                "Temporary containment "
                "duration expired."
            )

            self._active_blocks.pop(
                ip_address,
                None,
            )

            self._write_audit(
                block=block,

                event_type="EXPIRED",

                details={
                    "automatic":
                        True,

                    "simulation": (
                        block.mode
                        == "SIMULATION"
                    ),

                    "firewall_release_required":
                        False,

                    "firewall_blocked":
                        False,
                },
            )

            expired_or_pending.append(
                block
            )

        return expired_or_pending

    # ========================================================
    # EXPIRED / EXPIRY-PENDING BLOCKS
    # ========================================================

    def get_expired_blocks(
        self,
    ) -> list[dict[str, Any]]:
        """
        Discover expired containment records.

        For simulation records:
            They are immediately finalized as EXPIRED.

        For verified real blocks:
            They remain active as EXPIRY_PENDING or
            RELEASE_FAILED until the firewall release result
            is supplied to finalize_expiry().
        """

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            blocks = (
                self._discover_expired_locked(
                    now
                )
            )

            return [
                block.to_dict()
                for block in blocks
            ]

    # ========================================================
    # BACKWARD-COMPATIBLE EXPIRY METHOD
    # ========================================================

    def expire_blocks(
        self,
    ) -> list[dict[str, Any]]:
        """
        Backward-compatible alias.

        Real PF blocks are not removed from manager state
        merely because their TTL elapsed.

        They remain tracked until PF release is verified.
        """

        return self.get_expired_blocks()

    # ========================================================
    # FINALIZE AUTOMATIC EXPIRY
    # ========================================================

    def finalize_expiry(
        self,
        ip_address: str,
        firewall_result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Finalize expiry after firewall cleanup.

        For a previously verified real PF block, successful
        release requires BOTH:

            executed=True
            blocked=False

        Any other result is considered unverified.

        In that case the manager fails closed:
            - firewall_blocked remains True
            - status becomes RELEASE_FAILED
            - record remains active
            - future release attempts may retry
        """

        ip_address = (
            self._validate_ip(
                ip_address
            )
        )

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            block = (
                self._active_blocks.get(
                    ip_address
                )
            )

            # A simulation record may already have been
            # finalized by get_expired_blocks().
            if block is None:

                return {
                    "finalized":
                        False,

                    "message": (
                        "No active containment record "
                        "requires expiry finalization."
                    ),

                    "block":
                        None,
                }

            # ------------------------------------------------
            # A previously verified real PF block requires
            # verified firewall removal.
            # ------------------------------------------------

            if block.firewall_blocked:

                if firewall_result is None:

                    return {
                        "finalized":
                            False,

                        "released":
                            False,

                        "message": (
                            "Firewall release result is "
                            "required for a real block."
                        ),

                        "block":
                            block.to_dict(),
                    }

                executed = bool(
                    firewall_result.get(
                        "executed",
                        False,
                    )
                )

                reported_blocked = bool(
                    firewall_result.get(
                        "blocked",
                        True,
                    )
                )

                firewall_reason = str(
                    firewall_result.get(
                        "reason",
                        ""
                    )
                )

                block.firewall_executed = (
                    executed
                )

                block.firewall_reason = (
                    firewall_reason
                    or None
                )

                # --------------------------------------------
                # PF release successfully executed AND
                # verified.
                # --------------------------------------------

                if (
                    executed
                    and not reported_blocked
                ):

                    block.firewall_blocked = (
                        False
                    )

                    block.status = (
                        "EXPIRED"
                    )

                    block.released_at = (
                        now
                    )

                    block.release_reason = (
                        "Temporary containment duration "
                        "expired and firewall release "
                        "was verified."
                    )

                    self._active_blocks.pop(
                        ip_address,
                        None,
                    )

                    self._write_audit(
                        block=block,

                        event_type="EXPIRED",

                        details={
                            "automatic":
                                True,

                            "simulation":
                                False,

                            "firewall_release_executed":
                                True,

                            "firewall_still_blocked":
                                False,

                            "reported_firewall_blocked":
                                False,

                            "firewall_reason":
                                firewall_reason,
                        },
                    )

                    return {
                        "finalized":
                            True,

                        "released":
                            True,

                        "message": (
                            "Temporary containment expired "
                            "and PF release was verified."
                        ),

                        "block":
                            block.to_dict(),
                    }

                # --------------------------------------------
                # RELEASE FAILED / UNVERIFIED
                #
                # IMPORTANT FAIL-CLOSED RULE:
                #
                # This address was previously verified as
                # blocked. Unless release was both executed
                # and verified, continue treating it as
                # blocked regardless of an ambiguous adapter
                # result.
                # --------------------------------------------

                block.firewall_blocked = True

                block.status = (
                    "RELEASE_FAILED"
                )

                block.release_reason = (
                    "Temporary containment duration "
                    "expired, but firewall release "
                    "was not verified."
                )

                self._write_audit(
                    block=block,

                    event_type="RELEASE_FAILED",

                    details={
                        "automatic":
                            True,

                        "simulation":
                            False,

                        "firewall_release_executed":
                            executed,

                        # Authoritative manager state.
                        "firewall_still_blocked":
                            True,

                        # Preserve what the adapter reported
                        # for diagnosis/audit purposes.
                        "reported_firewall_blocked":
                            reported_blocked,

                        "firewall_reason":
                            firewall_reason,
                    },
                )

                return {
                    "finalized":
                        False,

                    "released":
                        False,

                    "message": (
                        "PF release was not verified. "
                        "Containment remains tracked."
                    ),

                    "block":
                        block.to_dict(),
                }

            # ------------------------------------------------
            # Non-firewall record.
            # ------------------------------------------------

            block.status = (
                "EXPIRED"
            )

            block.released_at = (
                now
            )

            block.release_reason = (
                "Temporary containment duration expired."
            )

            self._active_blocks.pop(
                ip_address,
                None,
            )

            self._write_audit(
                block=block,

                event_type="EXPIRED",

                details={
                    "automatic":
                        True,

                    "simulation": (
                        block.mode
                        == "SIMULATION"
                    ),

                    "firewall_release_required":
                        False,
                },
            )

            return {
                "finalized":
                    True,

                "released":
                    True,

                "message":
                    "Temporary containment expired.",

                "block":
                    block.to_dict(),
            }

    # ========================================================
    # CREATE TEMPORARY CONTAINMENT RECORD
    # ========================================================

    def create_block(
        self,
        ip_address: str,
        attack_label: str,
        risk_score: float,
        risk_level: str,
        reason: str,
        duration_seconds: int | None = None,
    ) -> dict[str, Any]:

        ip_address = (
            self._validate_ip(
                ip_address
            )
        )

        duration = (
            duration_seconds
            if duration_seconds is not None
            else self.default_duration_seconds
        )

        if duration <= 0:
            raise ValueError(
                "Block duration must be greater than zero."
            )

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            # Discover old records first.
            #
            # Real expired PF blocks remain active as
            # EXPIRY_PENDING/RELEASE_FAILED.
            self._discover_expired_locked(
                now
            )

            existing = (
                self._active_blocks.get(
                    ip_address
                )
            )

            # ------------------------------------------------
            # Duplicate active containment
            # ------------------------------------------------

            if existing is not None:

                self._write_audit(
                    block=existing,

                    event_type="DUPLICATE",

                    details={
                        "message": (
                            "Duplicate temporary "
                            "containment request."
                        ),

                        "requested_attack_label":
                            attack_label,

                        "requested_risk_score":
                            float(
                                risk_score
                            ),

                        "requested_risk_level":
                            risk_level,

                        "simulation": (
                            existing.mode
                            == "SIMULATION"
                        ),

                        "firewall_blocked":
                            existing.firewall_blocked,
                    },
                )

                return {
                    "created":
                        False,

                    "duplicate":
                        True,

                    "message": (
                        "IP already has an active "
                        "temporary containment record."
                    ),

                    "block":
                        existing.to_dict(),
                }

            # ------------------------------------------------
            # Initial state
            # ------------------------------------------------

            if FIREWALL_BLOCKING_ENABLED:

                initial_status = (
                    "PENDING_FIREWALL"
                )

                initial_mode = (
                    "ENFORCE"
                )

                event_type = (
                    "CONTAINMENT_PENDING"
                )

                message = (
                    "Temporary containment record "
                    "created. Firewall enforcement "
                    "is pending."
                )

            else:

                initial_status = (
                    "BLOCKED_SIMULATION"
                )

                initial_mode = (
                    "SIMULATION"
                )

                event_type = (
                    "BLOCKED_SIMULATION"
                )

                message = (
                    "Temporary containment record "
                    "created in simulation mode."
                )

            block = TemporaryBlock(
                block_id=(
                    "block-"
                    + uuid.uuid4().hex[:12]
                ),

                ip_address=ip_address,

                attack_label=attack_label,

                risk_score=float(
                    risk_score
                ),

                risk_level=risk_level,

                reason=reason,

                created_at=now,

                expires_at=(
                    now
                    + timedelta(
                        seconds=duration
                    )
                ),

                status=initial_status,

                mode=initial_mode,

                firewall_executed=False,

                firewall_blocked=False,

                firewall_reason=None,
            )

            self._active_blocks[
                ip_address
            ] = block

            self._history.append(
                block
            )

            self._write_audit(
                block=block,

                event_type=event_type,

                details={
                    "duration_seconds":
                        duration,

                    "simulation": (
                        initial_mode
                        == "SIMULATION"
                    ),

                    "real_firewall_block":
                        False,

                    "firewall_pending": (
                        initial_mode
                        == "ENFORCE"
                    ),
                },
            )

            return {
                "created":
                    True,

                "duplicate":
                    False,

                "message":
                    message,

                "block":
                    block.to_dict(),
            }

    # ========================================================
    # RECORD FIREWALL BLOCK RESULT
    # ========================================================

    def record_firewall_result(
        self,
        ip_address: str,
        firewall_result: dict[str, Any],
    ) -> dict[str, Any]:

        ip_address = (
            self._validate_ip(
                ip_address
            )
        )

        with self._lock:

            block = (
                self._active_blocks.get(
                    ip_address
                )
            )

            if block is None:

                return {
                    "updated":
                        False,

                    "message": (
                        "No active temporary containment "
                        "record exists for this IP."
                    ),

                    "block":
                        None,
                }

            executed = bool(
                firewall_result.get(
                    "executed",
                    False,
                )
            )

            blocked = bool(
                firewall_result.get(
                    "blocked",
                    False,
                )
            )

            firewall_reason = str(
                firewall_result.get(
                    "reason",
                    ""
                )
            )

            block.firewall_executed = (
                executed
            )

            block.firewall_blocked = (
                blocked
            )

            block.firewall_reason = (
                firewall_reason
                or None
            )

            if (
                executed
                and blocked
            ):

                block.status = (
                    "BLOCKED"
                )

                block.mode = (
                    "ENFORCE"
                )

                event_type = (
                    "BLOCKED"
                )

                message = (
                    "Real firewall containment "
                    "was executed and verified."
                )

            elif executed:

                block.status = (
                    "FAILED"
                )

                block.mode = (
                    "ENFORCE"
                )

                event_type = (
                    "BLOCK_FAILED"
                )

                message = (
                    "Firewall containment was attempted "
                    "but the target was not verified "
                    "as blocked."
                )

                self._active_blocks.pop(
                    ip_address,
                    None,
                )

            else:

                block.status = (
                    "FAILED"
                )

                block.mode = (
                    "ENFORCE"
                )

                event_type = (
                    "BLOCK_NOT_EXECUTED"
                )

                message = (
                    "Firewall containment was not "
                    "executed."
                )

                self._active_blocks.pop(
                    ip_address,
                    None,
                )

            self._write_audit(
                block=block,

                event_type=event_type,

                details={
                    "simulation":
                        False,

                    "firewall_executed":
                        executed,

                    "real_firewall_block":
                        blocked,

                    "firewall_reason":
                        firewall_reason,

                    "adapter_mode":
                        firewall_result.get(
                            "adapter_mode"
                        ),
                },
            )

            return {
                "updated":
                    True,

                "message":
                    message,

                "block":
                    block.to_dict(),
            }

    # ========================================================
    # RECORD MANUAL FIREWALL RELEASE RESULT
    # ========================================================

    def record_firewall_release_result(
        self,
        ip_address: str,
        firewall_result: dict[str, Any],
        *,
        reason: str = "Firewall release requested.",
    ) -> dict[str, Any]:

        ip_address = (
            self._validate_ip(
                ip_address
            )
        )

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            block = (
                self._active_blocks.get(
                    ip_address
                )
            )

            if block is None:

                return {
                    "updated":
                        False,

                    "released":
                        False,

                    "message": (
                        "No active temporary containment "
                        "record exists for this IP."
                    ),

                    "block":
                        None,
                }

            executed = bool(
                firewall_result.get(
                    "executed",
                    False,
                )
            )

            reported_blocked = bool(
                firewall_result.get(
                    "blocked",
                    True,
                )
            )

            firewall_reason = str(
                firewall_result.get(
                    "reason",
                    ""
                )
            )

            block.firewall_executed = (
                executed
            )

            block.firewall_reason = (
                firewall_reason
                or None
            )

            # ------------------------------------------------
            # Release successfully executed AND verified.
            # ------------------------------------------------

            if (
                executed
                and not reported_blocked
            ):

                block.firewall_blocked = (
                    False
                )

                block.status = (
                    "RELEASED"
                )

                block.released_at = (
                    now
                )

                block.release_reason = (
                    reason
                )

                self._active_blocks.pop(
                    ip_address,
                    None,
                )

                self._write_audit(
                    block=block,

                    event_type="RELEASED",

                    details={
                        "manual":
                            True,

                        "simulation":
                            False,

                        "firewall_release_executed":
                            True,

                        "firewall_still_blocked":
                            False,

                        "reported_firewall_blocked":
                            False,

                        "firewall_reason":
                            firewall_reason,
                    },
                )

                return {
                    "updated":
                        True,

                    "released":
                        True,

                    "message": (
                        "Real firewall containment "
                        "was released and verified."
                    ),

                    "block":
                        block.to_dict(),
                }

            # ------------------------------------------------
            # RELEASE FAILED / UNVERIFIED
            #
            # Fail closed.
            #
            # This method is used for a previously verified
            # real firewall block. Unless release is both
            # executed and verified, preserve the blocked
            # state.
            # ------------------------------------------------

            block.firewall_blocked = True

            block.status = (
                "RELEASE_FAILED"
            )

            block.release_reason = (
                "Firewall release was requested, but "
                "removal was not verified."
            )

            self._write_audit(
                block=block,

                event_type="RELEASE_FAILED",

                details={
                    "manual":
                        True,

                    "simulation":
                        False,

                    "firewall_release_executed":
                        executed,

                    # Authoritative fail-closed state.
                    "firewall_still_blocked":
                        True,

                    # Preserve adapter report separately.
                    "reported_firewall_blocked":
                        reported_blocked,

                    "firewall_reason":
                        firewall_reason,
                },
            )

            return {
                "updated":
                    True,

                "released":
                    False,

                "message": (
                    "Firewall release was not verified. "
                    "Containment record remains active."
                ),

                "block":
                    block.to_dict(),
            }

    # ========================================================
    # MANUAL RECORD RELEASE
    # ========================================================

    def release_block(
        self,
        ip_address: str,
        reason: str = "Manual release.",
    ) -> dict[str, Any]:

        ip_address = (
            self._validate_ip(
                ip_address
            )
        )

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            # Discover expiry without forgetting real PF state.
            self._discover_expired_locked(
                now
            )

            block = (
                self._active_blocks.get(
                    ip_address
                )
            )

            if block is None:

                return {
                    "released":
                        False,

                    "message": (
                        "No active temporary containment "
                        "record exists for this IP."
                    ),

                    "block":
                        None,
                }

            # Real PF rule must be removed first.
            if (
                block.mode == "ENFORCE"
                and block.firewall_blocked
            ):

                return {
                    "released":
                        False,

                    "requires_firewall_release":
                        True,

                    "message": (
                        "This IP has a verified real firewall "
                        "block. Execute the PF release first "
                        "and record its result."
                    ),

                    "block":
                        block.to_dict(),
                }

            block.status = (
                "RELEASED"
            )

            block.released_at = (
                now
            )

            block.release_reason = (
                reason
            )

            self._active_blocks.pop(
                ip_address,
                None,
            )

            self._write_audit(
                block=block,

                event_type="RELEASED",

                details={
                    "manual":
                        True,

                    "simulation": (
                        block.mode
                        == "SIMULATION"
                    ),

                    "real_firewall_block":
                        False,
                },
            )

            return {
                "released":
                    True,

                "requires_firewall_release":
                    False,

                "message": (
                    "Temporary containment "
                    "record released."
                ),

                "block":
                    block.to_dict(),
            }

    # ========================================================
    # ACTIVE BLOCKS
    # ========================================================

    def active_blocks(
        self,
    ) -> list[dict[str, Any]]:

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            self._discover_expired_locked(
                now
            )

            return [
                block.to_dict()
                for block
                in self._active_blocks.values()
            ]

    # ========================================================
    # HISTORY
    # ========================================================

    def history(
        self,
    ) -> list[dict[str, Any]]:

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            self._discover_expired_locked(
                now
            )

            return [
                block.to_dict()
                for block
                in self._history
            ]

    # ========================================================
    # STATUS
    # ========================================================

    def status(
        self,
    ) -> dict[str, Any]:

        now = datetime.now(
            timezone.utc
        )

        with self._lock:

            self._discover_expired_locked(
                now
            )

            real_block_count = sum(
                1
                for block
                in self._active_blocks.values()
                if block.firewall_blocked
            )

            simulation_block_count = sum(
                1
                for block
                in self._active_blocks.values()
                if block.mode == "SIMULATION"
            )

            pending_block_count = sum(
                1
                for block
                in self._active_blocks.values()
                if block.status
                == "PENDING_FIREWALL"
            )

            expiry_pending_count = sum(
                1
                for block
                in self._active_blocks.values()
                if block.status
                == "EXPIRY_PENDING"
            )

            release_failed_count = sum(
                1
                for block
                in self._active_blocks.values()
                if block.status
                == "RELEASE_FAILED"
            )

            return {
                "mode":
                    self.mode,

                "firewall_master_switch":
                    FIREWALL_BLOCKING_ENABLED,

                "default_duration_seconds":
                    self.default_duration_seconds,

                "active_block_count":
                    len(
                        self._active_blocks
                    ),

                "real_block_count":
                    real_block_count,

                "simulation_block_count":
                    simulation_block_count,

                "pending_block_count":
                    pending_block_count,

                "expiry_pending_count":
                    expiry_pending_count,

                "release_failed_count":
                    release_failed_count,

                "history_count":
                    len(
                        self._history
                    ),
            }