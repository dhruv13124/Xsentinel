"""
XSentinel macOS PF firewall adapter.

Supports two operating modes:

DRY_RUN:
    FIREWALL_BLOCKING_ENABLED = False
    No operating-system firewall changes are performed.

ENFORCE:
    FIREWALL_BLOCKING_ENABLED = True
    XSentinel may add/remove validated IPv4 addresses from its
    dedicated macOS PF table.

IMPORTANT:
    XSentinel does NOT automatically enable macOS PF.

    PF must already be enabled by an administrator before
    real containment can occur.

The adapter never modifies /etc/pf.conf and never flushes the
main PF ruleset.

PF block/release operations are serialized with a re-entrant
lock so that live-flow containment and automatic TTL release
cannot modify the XSentinel PF table concurrently.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import subprocess
import threading

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from config import FIREWALL_BLOCKING_ENABLED


# ============================================================
# PF CONFIGURATION
# ============================================================

PF_ANCHOR_NAME = "com.apple/xsentinel"
PF_TABLE_NAME = "xsentinel_blocked"

PFCTL_PATH = "/sbin/pfctl"

DEFAULT_DURATION_SECONDS = 300
COMMAND_TIMEOUT_SECONDS = 10


# ============================================================
# FIREWALL PLAN
# ============================================================

@dataclass(frozen=True)
class FirewallPlan:

    action: str
    target_ip: str
    duration_seconds: int

    created_at: str
    expires_at: str

    adapter_mode: str

    anchor_name: str
    table_name: str

    master_switch_enabled: bool
    execution_allowed: bool

    executed: bool
    blocked: bool

    reason: str

    def to_dict(
        self,
    ) -> dict[str, Any]:

        return asdict(self)


# ============================================================
# PF FIREWALL ADAPTER
# ============================================================

class PFFirewallAdapter:

    def __init__(
        self,
        anchor_name: str = PF_ANCHOR_NAME,
        table_name: str = PF_TABLE_NAME,
    ) -> None:

        self.anchor_name = anchor_name
        self.table_name = table_name

        # ----------------------------------------------------
        # Serialize PF operations.
        #
        # Live flow processing may request a block from the
        # Scapy callback thread while the asyncio containment
        # expiry task requests a release.
        #
        # RLock is required because execute_block() and
        # execute_release() call is_blocked(), which also
        # acquires this same lock.
        # ----------------------------------------------------

        self._pf_lock = (
            threading.RLock()
        )

    # ========================================================
    # MODE
    # ========================================================

    @property
    def adapter_mode(
        self,
    ) -> str:

        return (
            "ENFORCE"
            if FIREWALL_BLOCKING_ENABLED
            else "DRY_RUN"
        )

    # ========================================================
    # VALIDATION
    # ========================================================

    @staticmethod
    def _validate_ip(
        ip_address: str,
    ) -> str:

        if not ip_address:

            raise ValueError(
                "Firewall target IP is required."
            )

        try:

            parsed = (
                ipaddress.ip_address(
                    ip_address
                )
            )

        except ValueError as exc:

            raise ValueError(
                f"Invalid firewall target IP: "
                f"{ip_address}"
            ) from exc

        if parsed.version != 4:

            raise ValueError(
                "XSentinel PF containment currently "
                "supports IPv4 only."
            )

        return str(
            parsed
        )

    @staticmethod
    def _validate_duration(
        duration_seconds: int,
    ) -> int:

        duration = int(
            duration_seconds
        )

        if duration <= 0:

            raise ValueError(
                "Firewall containment duration must "
                "be greater than zero."
            )

        return duration

    # ========================================================
    # EXECUTION SAFETY
    # ========================================================

    @staticmethod
    def _is_macos(
    ) -> bool:

        return (
            platform.system()
            == "Darwin"
        )

    @staticmethod
    def _is_privileged(
    ) -> bool:

        return (
            hasattr(
                os,
                "geteuid",
            )
            and os.geteuid() == 0
        )

    def _execution_allowed(
        self,
    ) -> bool:

        return (
            bool(
                FIREWALL_BLOCKING_ENABLED
            )
            and self._is_macos()
            and self._is_privileged()
            and os.path.exists(
                PFCTL_PATH
            )
        )

    # ========================================================
    # PF COMMAND EXECUTION
    # ========================================================

    @staticmethod
    def _run_pfctl(
        arguments: list[str],
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:

        return subprocess.run(
            [
                PFCTL_PATH,
                *arguments,
            ],

            input=input_text,

            text=True,

            capture_output=True,

            timeout=(
                COMMAND_TIMEOUT_SECONDS
            ),

            check=False,

            shell=False,
        )

    # ========================================================
    # PLAN BLOCK
    # ========================================================

    def plan_block(
        self,
        ip_address: str,
        duration_seconds: int = DEFAULT_DURATION_SECONDS,
    ) -> dict[str, Any]:

        target_ip = (
            self._validate_ip(
                ip_address
            )
        )

        duration = (
            self._validate_duration(
                duration_seconds
            )
        )

        now = datetime.now(
            timezone.utc
        )

        expires_at = (
            now
            + timedelta(
                seconds=duration
            )
        )

        master_switch_enabled = bool(
            FIREWALL_BLOCKING_ENABLED
        )

        execution_allowed = (
            self._execution_allowed()
        )

        if not master_switch_enabled:

            reason = (
                "Firewall master switch is disabled. "
                "Dry-run plan generated only."
            )

        elif not execution_allowed:

            reason = (
                "Firewall master switch is enabled, "
                "but real PF execution is not "
                "currently allowed."
            )

        else:

            reason = (
                "Firewall enforcement prerequisites "
                "passed. Block may be executed."
            )

        plan = FirewallPlan(

            action="BLOCK",

            target_ip=target_ip,

            duration_seconds=duration,

            created_at=(
                now.isoformat()
            ),

            expires_at=(
                expires_at.isoformat()
            ),

            adapter_mode=(
                self.adapter_mode
            ),

            anchor_name=(
                self.anchor_name
            ),

            table_name=(
                self.table_name
            ),

            master_switch_enabled=(
                master_switch_enabled
            ),

            execution_allowed=(
                execution_allowed
            ),

            executed=False,

            blocked=False,

            reason=reason,
        )

        return plan.to_dict()

    # ========================================================
    # PLAN RELEASE
    # ========================================================

    def plan_release(
        self,
        ip_address: str,
    ) -> dict[str, Any]:

        target_ip = (
            self._validate_ip(
                ip_address
            )
        )

        now = datetime.now(
            timezone.utc
        )

        execution_allowed = (
            self._execution_allowed()
        )

        return {

            "action":
                "RELEASE",

            "target_ip":
                target_ip,

            "created_at":
                now.isoformat(),

            "adapter_mode":
                self.adapter_mode,

            "anchor_name":
                self.anchor_name,

            "table_name":
                self.table_name,

            "master_switch_enabled":
                bool(
                    FIREWALL_BLOCKING_ENABLED
                ),

            "execution_allowed":
                execution_allowed,

            "executed":
                False,

            "blocked":
                False,

            "reason":
                (
                    "Release plan generated. "
                    "No firewall operation was executed."
                ),
        }

    # ========================================================
    # INSTALL / VERIFY XSENTINEL PF RULES
    # ========================================================

    def _ensure_rules(
        self,
    ) -> tuple[bool, str]:

        check = self._run_pfctl(
            [
                "-a",
                self.anchor_name,
                "-sr",
            ]
        )

        if check.returncode == 0:

            current_rules = (
                check.stdout
            )

            table_reference = (
                f"<{self.table_name}>"
            )

            has_source_rule = (
                "block drop quick"
                in current_rules
                and (
                    f"from {table_reference}"
                    in current_rules
                )
            )

            has_destination_rule = (
                "block drop quick"
                in current_rules
                and (
                    f"to {table_reference}"
                    in current_rules
                )
            )

            if (
                has_source_rule
                and has_destination_rule
            ):

                return (
                    True,
                    (
                        "XSentinel PF rules are "
                        "already loaded."
                    ),
                )

        # ----------------------------------------------------
        # Load only the dedicated XSentinel anchor.
        # ----------------------------------------------------

        rules = (
            f"table <{self.table_name}> persist\n"
            f"block drop quick "
            f"from <{self.table_name}> to any\n"
            f"block drop quick "
            f"to <{self.table_name}>\n"
        )

        result = self._run_pfctl(
            [
                "-a",
                self.anchor_name,
                "-f",
                "-",
            ],

            input_text=rules,
        )

        if result.returncode != 0:

            return (
                False,
                (
                    result.stderr.strip()
                    or
                    "Unable to load XSentinel PF rules."
                ),
            )

        # ----------------------------------------------------
        # Verify rules after loading.
        # ----------------------------------------------------

        verify = self._run_pfctl(
            [
                "-a",
                self.anchor_name,
                "-sr",
            ]
        )

        if verify.returncode != 0:

            return (
                False,
                (
                    verify.stderr.strip()
                    or
                    "Unable to verify XSentinel PF rules."
                ),
            )

        loaded_rules = (
            verify.stdout
        )

        table_reference = (
            f"<{self.table_name}>"
        )

        has_source_rule = (
            "block drop quick"
            in loaded_rules
            and (
                f"from {table_reference}"
                in loaded_rules
            )
        )

        has_destination_rule = (
            "block drop quick"
            in loaded_rules
            and (
                f"to {table_reference}"
                in loaded_rules
            )
        )

        if not (
            has_source_rule
            and has_destination_rule
        ):

            return (
                False,
                (
                    "XSentinel PF rules were loaded "
                    "but could not be verified."
                ),
            )

        return (
            True,
            (
                "XSentinel PF rules loaded "
                "and verified."
            ),
        )

    # ========================================================
    # PF STATUS
    # ========================================================

    def _pf_enabled(
        self,
    ) -> bool:

        result = self._run_pfctl(
            [
                "-s",
                "info",
            ]
        )

        if result.returncode != 0:

            return False

        return (
            "Status: Enabled"
            in result.stdout
        )

    # ========================================================
    # REQUIRE PF TO ALREADY BE ENABLED
    # ========================================================

    def _require_pf_enabled(
        self,
    ) -> tuple[bool, str]:

        if self._pf_enabled():

            return (
                True,
                "PF is enabled.",
            )

        return (
            False,
            (
                "PF is disabled. XSentinel will not "
                "automatically enable the host firewall."
            ),
        )

    # ========================================================
    # TABLE QUERY
    # ========================================================

    def _table_addresses(
        self,
    ) -> set[str]:

        result = self._run_pfctl(
            [
                "-a",
                self.anchor_name,

                "-t",
                self.table_name,

                "-T",
                "show",
            ]
        )

        if result.returncode != 0:

            return set()

        addresses: set[str] = set()

        for line in (
            result.stdout.splitlines()
        ):

            value = line.strip()

            if not value:

                continue

            try:

                parsed = (
                    ipaddress.ip_address(
                        value
                    )
                )

            except ValueError:

                continue

            addresses.add(
                str(parsed)
            )

        return addresses

    def is_blocked(
        self,
        ip_address: str,
    ) -> bool:

        target_ip = (
            self._validate_ip(
                ip_address
            )
        )

        # ----------------------------------------------------
        # is_blocked() can be called directly or from an
        # already-locked block/release transaction.
        #
        # RLock safely permits re-entry by the same thread.
        # ----------------------------------------------------

        with self._pf_lock:

            return (
                target_ip
                in self._table_addresses()
            )

    # ========================================================
    # EXECUTE BLOCK - PUBLIC SERIALIZED ENTRY POINT
    # ========================================================

    def execute_block(
        self,
        ip_address: str,
        duration_seconds: int = DEFAULT_DURATION_SECONDS,
    ) -> dict[str, Any]:

        with self._pf_lock:

            return self._execute_block_locked(
                ip_address=ip_address,
                duration_seconds=duration_seconds,
            )

    # ========================================================
    # EXECUTE BLOCK - INTERNAL LOCKED IMPLEMENTATION
    # ========================================================

    def _execute_block_locked(
        self,
        ip_address: str,
        duration_seconds: int = DEFAULT_DURATION_SECONDS,
    ) -> dict[str, Any]:

        plan = self.plan_block(
            ip_address,
            duration_seconds,
        )

        target_ip = (
            plan["target_ip"]
        )

        # ----------------------------------------------------
        # Master safety gate
        # ----------------------------------------------------

        if not FIREWALL_BLOCKING_ENABLED:

            plan["reason"] = (
                "Firewall master switch is disabled. "
                "No firewall operation was executed."
            )

            return plan

        # ----------------------------------------------------
        # Platform / privilege safety gate
        # ----------------------------------------------------

        if not self._execution_allowed():

            plan["reason"] = (
                "Firewall execution denied. "
                "XSentinel requires macOS, root "
                "privileges, and pfctl."
            )

            return plan

        # ----------------------------------------------------
        # Ensure dedicated XSentinel rules exist
        # ----------------------------------------------------

        try:

            rules_ok, rules_reason = (
                self._ensure_rules()
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["executed"] = False
            plan["blocked"] = False

            plan["reason"] = (
                "PF rule initialization failed: "
                f"{exc}"
            )

            return plan

        if not rules_ok:

            plan["executed"] = False
            plan["blocked"] = False

            plan["reason"] = (
                "PF rule installation failed: "
                f"{rules_reason}"
            )

            return plan

        # ----------------------------------------------------
        # Require PF to already be enabled
        # ----------------------------------------------------

        try:

            pf_ok, pf_reason = (
                self._require_pf_enabled()
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["executed"] = False
            plan["blocked"] = False

            plan["reason"] = (
                "PF availability check failed: "
                f"{exc}"
            )

            return plan

        if not pf_ok:

            plan["executed"] = False
            plan["blocked"] = False

            plan["reason"] = (
                "PF availability check failed: "
                f"{pf_reason}"
            )

            return plan

        # ----------------------------------------------------
        # Add target to dedicated PF table
        # ----------------------------------------------------

        try:

            result = self._run_pfctl(
                [
                    "-a",
                    self.anchor_name,

                    "-t",
                    self.table_name,

                    "-T",
                    "add",

                    target_ip,
                ]
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["executed"] = True
            plan["blocked"] = False

            plan["reason"] = (
                "PF block command failed: "
                f"{exc}"
            )

            return plan

        plan["executed"] = True

        if result.returncode != 0:

            plan["blocked"] = False

            plan["reason"] = (
                result.stderr.strip()
                or
                "PF failed to add the target IP."
            )

            return plan

        # ----------------------------------------------------
        # Verify target exists in PF table
        # ----------------------------------------------------

        try:

            blocked = (
                self.is_blocked(
                    target_ip
                )
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["blocked"] = False

            plan["reason"] = (
                "PF block command completed, "
                "but verification failed: "
                f"{exc}"
            )

            return plan

        plan["blocked"] = (
            blocked
        )

        if blocked:

            plan["reason"] = (
                "Target IP was added to the "
                "XSentinel PF table and verified."
            )

        else:

            plan["reason"] = (
                "PF command completed, but the "
                "target IP could not be verified "
                "in the PF table."
            )

        return plan

    # ========================================================
    # EXECUTE RELEASE - PUBLIC SERIALIZED ENTRY POINT
    # ========================================================

    def execute_release(
        self,
        ip_address: str,
    ) -> dict[str, Any]:

        with self._pf_lock:

            return self._execute_release_locked(
                ip_address=ip_address,
            )

    # ========================================================
    # EXECUTE RELEASE - INTERNAL LOCKED IMPLEMENTATION
    # ========================================================

    def _execute_release_locked(
        self,
        ip_address: str,
    ) -> dict[str, Any]:

        plan = self.plan_release(
            ip_address
        )

        target_ip = (
            plan["target_ip"]
        )

        # ----------------------------------------------------
        # Master safety gate
        # ----------------------------------------------------

        if not FIREWALL_BLOCKING_ENABLED:

            plan["reason"] = (
                "Firewall master switch is disabled. "
                "No firewall release was executed."
            )

            return plan

        # ----------------------------------------------------
        # Platform / privilege safety gate
        # ----------------------------------------------------

        if not self._execution_allowed():

            plan["reason"] = (
                "Firewall release denied. "
                "XSentinel requires macOS, root "
                "privileges, and pfctl."
            )

            return plan

        # ----------------------------------------------------
        # Require PF to already be enabled
        # ----------------------------------------------------

        try:

            pf_ok, pf_reason = (
                self._require_pf_enabled()
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["executed"] = False

            # Fail closed.
            plan["blocked"] = True

            plan["reason"] = (
                "PF availability check failed "
                "during release: "
                f"{exc}"
            )

            return plan

        if not pf_ok:

            plan["executed"] = False

            try:

                plan["blocked"] = (
                    self.is_blocked(
                        target_ip
                    )
                )

            except (
                subprocess.TimeoutExpired,
                OSError,
            ):

                plan["blocked"] = True

            plan["reason"] = (
                "PF release was not executed: "
                f"{pf_reason}"
            )

            return plan

        # ----------------------------------------------------
        # Remove target from dedicated PF table
        # ----------------------------------------------------

        try:

            result = self._run_pfctl(
                [
                    "-a",
                    self.anchor_name,

                    "-t",
                    self.table_name,

                    "-T",
                    "delete",

                    target_ip,
                ]
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["executed"] = True
            plan["blocked"] = True

            plan["reason"] = (
                "PF release command failed: "
                f"{exc}"
            )

            return plan

        plan["executed"] = True

        if result.returncode != 0:

            try:

                plan["blocked"] = (
                    self.is_blocked(
                        target_ip
                    )
                )

            except (
                subprocess.TimeoutExpired,
                OSError,
            ):

                # Fail closed.
                plan["blocked"] = True

            plan["reason"] = (
                result.stderr.strip()
                or
                "PF failed to remove the target IP."
            )

            return plan

        # ----------------------------------------------------
        # Verify release
        # ----------------------------------------------------

        try:

            still_blocked = (
                self.is_blocked(
                    target_ip
                )
            )

        except (
            subprocess.TimeoutExpired,
            OSError,
        ) as exc:

            plan["blocked"] = True

            plan["reason"] = (
                "PF release command completed, "
                "but release verification failed: "
                f"{exc}"
            )

            return plan

        plan["blocked"] = (
            still_blocked
        )

        if not still_blocked:

            plan["reason"] = (
                "Target IP was removed from the "
                "XSentinel PF table and release "
                "was verified."
            )

        else:

            plan["reason"] = (
                "PF release command completed, "
                "but the target IP is still present "
                "in the PF table."
            )

        return plan

    # ========================================================
    # STATUS
    # ========================================================

    def status(
        self,
    ) -> dict[str, Any]:

        pf_enabled = False

        if (
            self._is_macos()
            and os.path.exists(
                PFCTL_PATH
            )
        ):

            try:

                pf_enabled = (
                    self._pf_enabled()
                )

            except (
                subprocess.TimeoutExpired,
                OSError,
            ):

                pf_enabled = False

        return {

            "platform":
                platform.system(),

            "backend":
                "PF",

            "adapter_mode":
                self.adapter_mode,

            "anchor_name":
                self.anchor_name,

            "table_name":
                self.table_name,

            "master_switch_enabled":
                bool(
                    FIREWALL_BLOCKING_ENABLED
                ),

            "execution_allowed":
                self._execution_allowed(),

            "real_firewall_operations":
                bool(
                    FIREWALL_BLOCKING_ENABLED
                ),

            "pf_enabled":
                pf_enabled,
        }