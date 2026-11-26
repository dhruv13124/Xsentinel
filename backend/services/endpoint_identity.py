"""
XSentinel Endpoint Identity

Purpose:
    Determine which endpoint of a captured network flow belongs
    to the local machine and which endpoint is remote.

IMPORTANT:
    - This module does NOT modify ML flow direction.
    - It does NOT modify the firewall.
    - It does NOT block IP addresses.
    - If endpoint ownership cannot be determined safely,
      containment must not proceed.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
import subprocess
from typing import Optional


# ============================================================
# ENDPOINT IDENTITY RESULT
# ============================================================

@dataclass(frozen=True)
class EndpointIdentity:
    local_ip: Optional[str]
    local_port: Optional[int]

    remote_ip: Optional[str]
    remote_port: Optional[int]

    direction: str

    resolved: bool
    reason: str


# ============================================================
# GET LOCAL INTERFACE IPV4
# ============================================================

def get_interface_ipv4(
    interface: str,
) -> Optional[str]:
    """
    Return the IPv4 address currently assigned to a macOS
    network interface.

    Example:
        en0 -> 192.168.0.198

    Returns None if the address cannot be determined.
    """

    try:
        result = subprocess.run(
            [
                "/usr/sbin/ipconfig",
                "getifaddr",
                interface,
            ],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )

        address = result.stdout.strip()

        if not address:
            return None

        parsed = ipaddress.ip_address(address)

        if parsed.version != 4:
            return None

        return str(parsed)

    except (
        subprocess.SubprocessError,
        ValueError,
        OSError,
    ):
        return None


# ============================================================
# FALLBACK LOCAL IPV4 DISCOVERY
# ============================================================

def get_fallback_local_ipv4() -> Optional[str]:
    """
    Best-effort fallback when interface-specific lookup fails.

    No packets need to be transmitted by connect() for a UDP
    socket in this use case; it allows the OS routing table to
    select the local source address.
    """

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM,
    )

    try:
        sock.connect(
            ("8.8.8.8", 80)
        )

        address = sock.getsockname()[0]

        parsed = ipaddress.ip_address(
            address
        )

        if parsed.version != 4:
            return None

        return str(parsed)

    except (
        OSError,
        ValueError,
    ):
        return None

    finally:
        sock.close()


# ============================================================
# RESOLVE LOCAL ADDRESS
# ============================================================

def resolve_local_ipv4(
    interface: str,
) -> Optional[str]:

    address = get_interface_ipv4(
        interface
    )

    if address is not None:
        return address

    return get_fallback_local_ipv4()


# ============================================================
# IDENTIFY FLOW ENDPOINTS
# ============================================================

def identify_flow_endpoints(
    *,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    interface: str,
    local_ip: Optional[str] = None,
) -> EndpointIdentity:
    """
    Identify the local-machine endpoint and the remote endpoint.

    This does NOT redefine the flow's forward/backward
    directions. It only provides endpoint ownership for
    containment decisions.

    direction:
        OUTBOUND:
            src is local, dst is remote.

        INBOUND:
            dst is local, src is remote.

        LOCAL:
            both endpoints belong to this machine.

        UNRESOLVED:
            ownership cannot be determined safely.
    """

    if local_ip is None:
        local_ip = resolve_local_ipv4(
            interface
        )

    if local_ip is None:
        return EndpointIdentity(
            local_ip=None,
            local_port=None,
            remote_ip=None,
            remote_port=None,
            direction="UNRESOLVED",
            resolved=False,
            reason=(
                "Local interface IPv4 address "
                "could not be determined."
            ),
        )

    try:
        local_address = ipaddress.ip_address(
            local_ip
        )

        source_address = ipaddress.ip_address(
            src_ip
        )

        destination_address = (
            ipaddress.ip_address(
                dst_ip
            )
        )

    except ValueError:

        return EndpointIdentity(
            local_ip=None,
            local_port=None,
            remote_ip=None,
            remote_port=None,
            direction="UNRESOLVED",
            resolved=False,
            reason=(
                "One or more flow IP addresses "
                "are invalid."
            ),
        )

    if (
        local_address.version != 4
        or source_address.version != 4
        or destination_address.version != 4
    ):
        return EndpointIdentity(
            local_ip=None,
            local_port=None,
            remote_ip=None,
            remote_port=None,
            direction="UNRESOLVED",
            resolved=False,
            reason=(
                "Only IPv4 endpoint identity "
                "is currently supported."
            ),
        )

    source_is_local = (
        source_address == local_address
    )

    destination_is_local = (
        destination_address
        == local_address
    )

    # --------------------------------------------------------
    # OUTBOUND
    # --------------------------------------------------------

    if (
        source_is_local
        and not destination_is_local
    ):
        return EndpointIdentity(
            local_ip=str(source_address),
            local_port=src_port,

            remote_ip=str(
                destination_address
            ),
            remote_port=dst_port,

            direction="OUTBOUND",
            resolved=True,
            reason=(
                "Source endpoint belongs to "
                "the monitored local interface."
            ),
        )

    # --------------------------------------------------------
    # INBOUND
    # --------------------------------------------------------

    if (
        destination_is_local
        and not source_is_local
    ):
        return EndpointIdentity(
            local_ip=str(
                destination_address
            ),
            local_port=dst_port,

            remote_ip=str(source_address),
            remote_port=src_port,

            direction="INBOUND",
            resolved=True,
            reason=(
                "Destination endpoint belongs "
                "to the monitored local interface."
            ),
        )

    # --------------------------------------------------------
    # LOCAL -> LOCAL
    # --------------------------------------------------------

    if (
        source_is_local
        and destination_is_local
    ):
        return EndpointIdentity(
            local_ip=str(local_address),
            local_port=None,
            remote_ip=None,
            remote_port=None,
            direction="LOCAL",
            resolved=False,
            reason=(
                "Both endpoints belong to the "
                "local machine. No remote "
                "containment target exists."
            ),
        )

    # --------------------------------------------------------
    # NEITHER ENDPOINT IS LOCAL
    # --------------------------------------------------------

    return EndpointIdentity(
        local_ip=str(local_address),
        local_port=None,
        remote_ip=None,
        remote_port=None,
        direction="UNRESOLVED",
        resolved=False,
        reason=(
            "Neither flow endpoint matches the "
            "monitored interface IPv4 address."
        ),
    )