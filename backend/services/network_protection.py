"""
XSentinel network infrastructure protection.

Discovers important addresses used by the local macOS host so
that future containment logic can explicitly protect them.

This module performs NO firewall modifications.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class ProtectedNetworkState:
    interface: str
    local_ipv4: str | None
    default_gateway: str | None
    dns_servers: tuple[str, ...]

    @property
    def protected_ips(self) -> set[str]:
        addresses: set[str] = {
            "127.0.0.1",
            "::1",
        }

        if self.local_ipv4:
            addresses.add(self.local_ipv4)

        if self.default_gateway:
            addresses.add(self.default_gateway)

        addresses.update(self.dns_servers)

        return addresses


def _run_command(
    command: list[str],
) -> str:
    """
    Run a read-only system command.

    Returns an empty string if discovery fails.
    """

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )

        if result.returncode != 0:
            return ""

        return result.stdout

    except (
        subprocess.SubprocessError,
        OSError,
    ):
        return ""


def get_interface_ipv4(
    interface: str,
) -> str | None:

    output = _run_command(
        [
            "/usr/sbin/ipconfig",
            "getifaddr",
            interface,
        ]
    ).strip()

    if not output:
        return None

    try:
        address = ipaddress.ip_address(output)

        if address.version != 4:
            return None

        return str(address)

    except ValueError:
        return None


def get_default_gateway() -> str | None:

    output = _run_command(
        [
            "/sbin/route",
            "-n",
            "get",
            "default",
        ]
    )

    match = re.search(
        r"^\s*gateway:\s*(\S+)",
        output,
        re.MULTILINE,
    )

    if not match:
        return None

    candidate = match.group(1)

    try:
        return str(
            ipaddress.ip_address(candidate)
        )

    except ValueError:
        return None


def get_dns_servers() -> tuple[str, ...]:

    output = _run_command(
        [
            "/usr/sbin/scutil",
            "--dns",
        ]
    )

    discovered: set[str] = set()

    for match in re.finditer(
        r"nameserver\[\d+\]\s*:\s*(\S+)",
        output,
    ):
        candidate = match.group(1)

        # IPv6 scoped addresses can contain something such as
        # fe80::1%en0. Remove the scope only for validation.
        validation_candidate = candidate.split("%", 1)[0]

        try:
            ipaddress.ip_address(
                validation_candidate
            )

        except ValueError:
            continue

        discovered.add(candidate)

    return tuple(
        sorted(discovered)
    )


def discover_protected_network_state(
    interface: str = "en0",
) -> ProtectedNetworkState:

    return ProtectedNetworkState(
        interface=interface,
        local_ipv4=get_interface_ipv4(
            interface
        ),
        default_gateway=get_default_gateway(),
        dns_servers=get_dns_servers(),
    )