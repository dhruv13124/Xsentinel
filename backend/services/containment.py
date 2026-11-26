import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable


@dataclass
class ContainmentResult:
    success: bool
    status: str
    ip: str | None
    reason: str


# ============================================================
# IP SAFETY VALIDATION
# ============================================================

def validate_block_target(ip: str | None) -> ContainmentResult:
    """
    Validate an IPv4 address before it is allowed to reach
    the operating-system containment layer.

    This function does NOT modify the firewall.
    """

    if not ip:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=None,
            reason="No IP address supplied",
        )

    try:
        address = ipaddress.ip_address(ip)

    except ValueError:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Invalid IP address",
        )

    if address.version != 4:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="IPv6 containment is not enabled",
        )

    if address.is_loopback:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Loopback address is protected",
        )

    if address.is_unspecified:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Unspecified address cannot be blocked",
        )

    if address.is_multicast:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Multicast address cannot be blocked",
        )

    if address.is_link_local:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Link-local address is protected",
        )

    if address.is_private:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Private/local network address is protected",
        )

    if address.is_reserved:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=ip,
            reason="Reserved address cannot be blocked",
        )

    return ContainmentResult(
        success=True,
        status="ELIGIBLE",
        ip=str(address),
        reason="IP passed containment safety validation",
    )


# ============================================================
# REMOTE ENDPOINT IDENTIFICATION
# ============================================================

def determine_remote_ip(
    src_ip: str | None,
    dst_ip: str | None,
    local_ips: Iterable[str],
) -> ContainmentResult:
    """
    Determine which endpoint represents the remote host.

    Exactly one endpoint must match a known local IP.

    local -> remote:
        src is local, therefore dst is remote.

    remote -> local:
        dst is local, therefore src is remote.

    If neither or both endpoints are local, containment is
    skipped because the target cannot be identified safely.
    """

    if not src_ip or not dst_ip:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=None,
            reason="Source or destination IP is missing",
        )

    local_set = {
        str(ip)
        for ip in local_ips
        if ip
    }

    src_is_local = src_ip in local_set
    dst_is_local = dst_ip in local_set

    # Outbound:
    # local machine -> remote host
    if src_is_local and not dst_is_local:
        target = dst_ip

    # Inbound:
    # remote host -> local machine
    elif dst_is_local and not src_is_local:
        target = src_ip

    elif src_is_local and dst_is_local:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=None,
            reason="Both flow endpoints are local",
        )

    else:
        return ContainmentResult(
            success=False,
            status="SKIPPED",
            ip=None,
            reason=(
                "Neither flow endpoint matches a known "
                "local address"
            ),
        )

    # Never return the target directly without applying
    # containment safety validation.
    return validate_block_target(target)

# ============================================================
# LOCAL IPv4 ADDRESS DISCOVERY
# ============================================================

def get_local_ipv4_addresses() -> set[str]:
    """
    Discover IPv4 addresses belonging to the local machine.

    These addresses are used to determine which endpoint
    of a captured flow represents the protected host.

    This function does NOT modify the network or firewall.
    """

    addresses: set[str] = {
        "127.0.0.1",
    }

    # --------------------------------------------------------
    # Addresses associated with the hostname
    # --------------------------------------------------------

    hostname = socket.gethostname()

    try:
        for info in socket.getaddrinfo(
            hostname,
            None,
            socket.AF_INET,
        ):
            addresses.add(
                info[4][0]
            )

    except socket.gaierror:
        pass

    # --------------------------------------------------------
    # Determine primary outbound IPv4 address
    # --------------------------------------------------------

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM,
    )

    try:
        # connect() on a UDP socket here is only used to ask
        # the OS which local interface/address would be used.
        # No application data is sent.
        sock.connect(
            ("8.8.8.8", 80)
        )

        addresses.add(
            sock.getsockname()[0]
        )

    except OSError:
        pass

    finally:
        sock.close()

    return addresses