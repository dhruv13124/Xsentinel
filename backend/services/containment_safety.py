from __future__ import annotations

import ipaddress
from dataclasses import dataclass, asdict
from typing import Any


# ---------------------------------------------------------
# Containment decision
# ---------------------------------------------------------

@dataclass
class ContainmentDecision:
    allowed: bool
    reason: str
    source_ip: str | None
    risk_score: float
    risk_level: str
    containment_recommended: bool
    connection_direction: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------
# Static addresses that must never be blocked
# ---------------------------------------------------------

PROTECTED_IPS = {
    "127.0.0.1",
    "::1",
}


# ---------------------------------------------------------
# Safety evaluation
# ---------------------------------------------------------

def evaluate_containment(
    source_ip: str | None,
    risk_score: float,
    risk_level: str,
    containment_recommended: bool,
    connection_direction: str | None = None,
    protected_ips: set[str] | None = None,
) -> ContainmentDecision:

    # Normalize direction so lowercase/mixed-case values
    # cannot bypass direction checks.
    direction = (
        connection_direction.upper()
        if connection_direction
        else None
    )


    # -----------------------------------------------------
    # 1. Policy must recommend containment
    # -----------------------------------------------------

    if not containment_recommended:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Containment was not recommended "
                "by the response policy."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=False,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 2. Only CRITICAL flows are eligible
    # -----------------------------------------------------

    if risk_level != "CRITICAL":
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Only CRITICAL risk flows are eligible "
                "for automatic containment."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 3. Require high risk score
    # -----------------------------------------------------

    if risk_score < 80:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Risk score is below the automatic "
                "containment threshold."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 4. Endpoint identity must be resolved
    # -----------------------------------------------------

    if direction is None or direction == "UNRESOLVED":
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Connection direction is unresolved. "
                "Automatic containment is denied."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 5. Local-only traffic must never be contained
    # -----------------------------------------------------

    if direction == "LOCAL":
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Local-only traffic is protected from "
                "automatic containment."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 6. OUTBOUND automatic containment is disabled
    #
    # A remote endpoint in an outbound flow is not
    # necessarily an attacker. The local machine could be
    # the compromised endpoint.
    # -----------------------------------------------------

    if direction == "OUTBOUND":
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Automatic containment of outbound flows "
                "is disabled because the remote endpoint "
                "cannot safely be assumed to be an attacker."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 7. Only INBOUND flows can continue
    # -----------------------------------------------------

    if direction != "INBOUND":
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Unsupported connection direction. "
                "Automatic containment is denied."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 8. Remote target IP must exist
    # -----------------------------------------------------

    if not source_ip:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Remote containment target is unavailable. "
                "Firewall containment cannot be performed safely."
            ),
            source_ip=None,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 9. Target IP must be valid
    # -----------------------------------------------------

    try:
        ip = ipaddress.ip_address(source_ip)

    except ValueError:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Remote containment target IP is invalid."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 10. Dynamic + static infrastructure protection
    #
    # protected_ips can contain addresses discovered from
    # the current machine/network, for example:
    #
    #   - local interface IP
    #   - default gateway
    #   - configured DNS servers
    #
    # PROTECTED_IPS always contains our static protections.
    # -----------------------------------------------------

    dynamic_protected_ips = (
        protected_ips
        if protected_ips is not None
        else set()
    )

    all_protected_ips = (
        PROTECTED_IPS
        | dynamic_protected_ips
    )

    if source_ip in all_protected_ips:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Remote IP is protected local/network "
                "infrastructure and cannot be automatically "
                "contained."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 11. Never block loopback
    # -----------------------------------------------------

    if ip.is_loopback:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Loopback addresses are protected "
                "and cannot be blocked."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 12. Never block unspecified addresses
    # -----------------------------------------------------

    if ip.is_unspecified:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Unspecified addresses cannot be blocked."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 13. Never block multicast
    # -----------------------------------------------------

    if ip.is_multicast:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Multicast addresses are protected "
                "from automatic containment."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 14. Never block link-local
    # -----------------------------------------------------

    if ip.is_link_local:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Link-local addresses are protected "
                "from automatic containment."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # 15. Protect private/local addresses
    #
    # Private LAN addresses are never automatically blocked.
    # -----------------------------------------------------

    if ip.is_private:
        return ContainmentDecision(
            allowed=False,
            reason=(
                "Private/local network addresses are protected "
                "from automatic containment."
            ),
            source_ip=source_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            containment_recommended=True,
            connection_direction=direction,
        )


    # -----------------------------------------------------
    # All safety checks passed
    #
    # IMPORTANT:
    #
    # allowed=True means ELIGIBLE only.
    #
    # This function performs NO firewall action.
    # -----------------------------------------------------

    return ContainmentDecision(
        allowed=True,
        reason=(
            "Containment safety checks passed. "
            "Inbound remote endpoint is eligible "
            "for temporary blocking."
        ),
        source_ip=source_ip,
        risk_score=risk_score,
        risk_level=risk_level,
        containment_recommended=True,
        connection_direction=direction,
    )