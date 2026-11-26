"""
XSentinel Live Network Capture

Purpose:
    Capture real IPv4 TCP/UDP traffic from a network interface
    and group packets into bidirectional network flows.

Flow completion:
    - TCP RST: complete immediately.
    - TCP FIN: complete after FIN is observed from both directions.
    - TCP/UDP idle flow: complete after FLOW_IDLE_TIMEOUT.
    - Recently completed TCP flows are temporarily remembered so
      trailing ACK/retransmission packets do not create fake flows.

IMPORTANT:
    - No firewall modification.
    - No IP blocking.
    - IP addresses are metadata only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import time
from typing import Optional

from scapy.all import IP, TCP, UDP, AsyncSniffer


# ============================================================
# CONFIGURATION
# ============================================================

DEFAULT_INTERFACE = "en0"

# Flow lifecycle timeout.
# This is intentionally longer than the ~5-second
# activity threshold used for Active/Idle statistics.
FLOW_IDLE_TIMEOUT = 10.0

# After a TCP flow completes, remember its 5-tuple briefly
# so trailing ACK/retransmission packets do not create
# artificial one-packet flows.
CLOSED_FLOW_GRACE_PERIOD = 2.0


# ============================================================
# PACKET INFORMATION
# ============================================================

@dataclass
class PacketInfo:
    timestamp: float
    direction: str

    packet_length: int
    ip_header_length: int
    transport_header_length: int
    payload_length: int

    tcp_flags: int = 0
    tcp_window: Optional[int] = None

    @property
    def is_fin(self) -> bool:
        return bool(self.tcp_flags & 0x01)

    @property
    def is_rst(self) -> bool:
        return bool(self.tcp_flags & 0x04)


# ============================================================
# LIVE FLOW
# ============================================================

@dataclass
class LiveFlow:

    # First observed packet defines forward direction.
    src_ip: str
    src_port: int

    dst_ip: str
    dst_port: int

    protocol: int

    start_time: float
    last_seen: float

    packets: list[PacketInfo] = field(
        default_factory=list
    )

    forward_fin_seen: bool = False
    backward_fin_seen: bool = False


    # ========================================================
    # ADD PACKET
    # ========================================================

    def add_packet(
        self,
        packet,
        direction: str,
    ) -> PacketInfo:

        now = float(packet.time)

        packet_length = len(packet)

        # ----------------------------------------------------
        # IPv4 header
        # ----------------------------------------------------

        ip_header_length = (
            int(packet[IP].ihl or 5) * 4
        )

        transport_header_length = 0
        payload_length = 0

        tcp_flags = 0
        tcp_window = None

        # ----------------------------------------------------
        # TCP
        # ----------------------------------------------------

        if TCP in packet:

            transport_header_length = (
                int(packet[TCP].dataofs or 5) * 4
            )

            payload_length = len(
                bytes(packet[TCP].payload)
            )

            tcp_flags = int(
                packet[TCP].flags
            )

            tcp_window = int(
                packet[TCP].window
            )

        # ----------------------------------------------------
        # UDP
        # ----------------------------------------------------

        elif UDP in packet:

            transport_header_length = 8

            payload_length = len(
                bytes(packet[UDP].payload)
            )

        # ----------------------------------------------------
        # Store packet
        # ----------------------------------------------------

        info = PacketInfo(
            timestamp=now,
            direction=direction,

            packet_length=packet_length,

            ip_header_length=(
                ip_header_length
            ),

            transport_header_length=(
                transport_header_length
            ),

            payload_length=(
                payload_length
            ),

            tcp_flags=tcp_flags,
            tcp_window=tcp_window,
        )

        self.packets.append(info)

        self.last_seen = now

        # ----------------------------------------------------
        # FIN direction tracking
        # ----------------------------------------------------

        if (
            self.protocol == 6
            and info.is_fin
        ):

            if direction == "forward":
                self.forward_fin_seen = True

            elif direction == "backward":
                self.backward_fin_seen = True

        return info


    # ========================================================
    # FORWARD PACKETS
    # ========================================================

    @property
    def forward_packets(
        self,
    ) -> list[PacketInfo]:

        return [
            packet
            for packet in self.packets
            if packet.direction == "forward"
        ]


    # ========================================================
    # BACKWARD PACKETS
    # ========================================================

    @property
    def backward_packets(
        self,
    ) -> list[PacketInfo]:

        return [
            packet
            for packet in self.packets
            if packet.direction == "backward"
        ]


    # ========================================================
    # FLOW DURATION
    # ========================================================

    @property
    def duration_seconds(self) -> float:

        return max(
            0.0,
            self.last_seen - self.start_time,
        )


    # ========================================================
    # TCP FIN COMPLETION
    # ========================================================

    @property
    def tcp_fin_complete(self) -> bool:

        return (
            self.protocol == 6
            and self.forward_fin_seen
            and self.backward_fin_seen
        )


    # ========================================================
    # SUMMARY
    # ========================================================

    def summary(self) -> dict:

        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,

            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,

            "protocol": self.protocol,

            "start_time": (
                datetime.fromtimestamp(
                    self.start_time
                ).isoformat()
            ),

            "duration_seconds": round(
                self.duration_seconds,
                6,
            ),

            "total_packets": len(
                self.packets
            ),

            "forward_packets": len(
                self.forward_packets
            ),

            "backward_packets": len(
                self.backward_packets
            ),

            "forward_fin_seen": (
                self.forward_fin_seen
            ),

            "backward_fin_seen": (
                self.backward_fin_seen
            ),

            "completion_reason": getattr(
                self,
                "completion_reason",
                None,
            ),
        }


# ============================================================
# LIVE FLOW TRACKER
# ============================================================

class LiveFlowTracker:

    def __init__(
        self,
        interface: str = DEFAULT_INTERFACE,
        idle_timeout: float = FLOW_IDLE_TIMEOUT,
        on_flow=None,
    ):

        self.interface = interface
        self.idle_timeout = idle_timeout
        self.on_flow = on_flow

        # ----------------------------------------------------
        # Async packet capture
        # ----------------------------------------------------

        self.sniffer: AsyncSniffer | None = None

        # ----------------------------------------------------
        # Capture diagnostics
        # ----------------------------------------------------

        self.packet_count = 0
        self.ip_packet_count = 0
        self.tcp_packet_count = 0
        self.udp_packet_count = 0

        # ----------------------------------------------------
        # Active flows
        # ----------------------------------------------------

        self.flows: dict[
            tuple,
            LiveFlow,
        ] = {}

        # ----------------------------------------------------
        # Recently completed TCP flows
        # ----------------------------------------------------

        self.recently_closed: dict[
            tuple,
            float,
        ] = {}


    # ========================================================
    # PACKET ENDPOINT EXTRACTION
    # ========================================================

    @staticmethod
    def _packet_endpoints(packet):

        if IP not in packet:
            return None

        if TCP in packet:

            protocol = 6

            src_port = int(
                packet[TCP].sport
            )

            dst_port = int(
                packet[TCP].dport
            )

        elif UDP in packet:

            protocol = 17

            src_port = int(
                packet[UDP].sport
            )

            dst_port = int(
                packet[UDP].dport
            )

        else:

            return None

        return (
            str(packet[IP].src),
            src_port,

            str(packet[IP].dst),
            dst_port,

            protocol,
        )


    # ========================================================
    # BIDIRECTIONAL FLOW KEY
    # ========================================================

    @staticmethod
    def _canonical_key(
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: int,
    ):

        endpoint_a = (
            src_ip,
            src_port,
        )

        endpoint_b = (
            dst_ip,
            dst_port,
        )

        first, second = sorted(
            [
                endpoint_a,
                endpoint_b,
            ]
        )

        return (
            first,
            second,
            protocol,
        )


    # ========================================================
    # CLEAN RECENTLY CLOSED FLOWS
    # ========================================================

    def cleanup_recently_closed(
        self,
        now: float,
    ) -> None:

        for key, closed_at in list(
            self.recently_closed.items()
        ):

            if (
                now - closed_at
                >= CLOSED_FLOW_GRACE_PERIOD
            ):

                del self.recently_closed[key]


    # ========================================================
    # COMPLETE FLOW
    # ========================================================

    def complete_flow(
        self,
        key,
        reason: str,
    ) -> None:

        flow = self.flows.pop(
            key,
            None,
        )

        if flow is None:
            return

        # ----------------------------------------------------
        # Remember recently closed TCP connection
        # ----------------------------------------------------

        if flow.protocol == 6:

            self.recently_closed[
                key
            ] = flow.last_seen

        # ----------------------------------------------------
        # Completion reason
        # ----------------------------------------------------

        setattr(
            flow,
            "completion_reason",
            reason,
        )

        # ----------------------------------------------------
        # Send completed flow
        # ----------------------------------------------------

        if self.on_flow is not None:

            self.on_flow(flow)

        else:

            self.print_flow(
                flow,
                reason,
            )


    # ========================================================
    # PROCESS PACKET
    # ========================================================

    def process_packet(
        self,
        packet,
    ) -> None:

        endpoints = (
            self._packet_endpoints(
                packet
            )
        )

        if endpoints is None:
            return

        (
            src_ip,
            src_port,

            dst_ip,
            dst_port,

            protocol,
        ) = endpoints

        key = self._canonical_key(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
        )

        now = float(
            packet.time
        )

        # ----------------------------------------------------
        # Clean old recently-closed records
        # ----------------------------------------------------

        self.cleanup_recently_closed(
            now
        )

        # ----------------------------------------------------
        # Ignore trailing TCP packets
        # ----------------------------------------------------

        if (
            protocol == 6
            and key in self.recently_closed
        ):

            return

        # ----------------------------------------------------
        # Find active flow
        # ----------------------------------------------------

        flow = self.flows.get(
            key
        )

        # ----------------------------------------------------
        # NEW FLOW
        # ----------------------------------------------------

        if flow is None:

            flow = LiveFlow(
                src_ip=src_ip,
                src_port=src_port,

                dst_ip=dst_ip,
                dst_port=dst_port,

                protocol=protocol,

                start_time=now,
                last_seen=now,
            )

            self.flows[key] = flow

            direction = "forward"

        # ----------------------------------------------------
        # EXISTING FLOW
        # ----------------------------------------------------

        else:

            if (
                src_ip == flow.src_ip
                and src_port == flow.src_port
                and dst_ip == flow.dst_ip
                and dst_port == flow.dst_port
            ):

                direction = "forward"

            else:

                direction = "backward"

        # ----------------------------------------------------
        # ADD PACKET
        # ----------------------------------------------------

        packet_info = flow.add_packet(
            packet,
            direction,
        )

        # ----------------------------------------------------
        # TCP RST
        # ----------------------------------------------------

        if (
            protocol == 6
            and packet_info.is_rst
        ):

            self.complete_flow(
                key,
                reason="TCP_RST",
            )

            return

        # ----------------------------------------------------
        # TCP FIN
        # ----------------------------------------------------

        if (
            protocol == 6
            and flow.tcp_fin_complete
        ):

            self.complete_flow(
                key,
                reason="TCP_FIN",
            )

            return


    # ========================================================
    # IDLE FLOW EXPIRATION
    # ========================================================

    def expire_idle_flows(
        self,
    ) -> list[tuple[LiveFlow, str]]:

        now = time.time()

        expired = []

        for key, flow in list(
            self.flows.items()
        ):

            if (
                now - flow.last_seen
                >= self.idle_timeout
            ):

                expired.append(
                    (
                        flow,
                        "IDLE_TIMEOUT",
                    )
                )

                del self.flows[key]

        return expired


    # ========================================================
    # HANDLE EXPIRED FLOWS
    # ========================================================

    def handle_expired_flows(
        self,
    ) -> None:

        expired = (
            self.expire_idle_flows()
        )

        for flow, reason in expired:

            setattr(
                flow,
                "completion_reason",
                reason,
            )

            if self.on_flow is not None:

                self.on_flow(flow)

            else:

                self.print_flow(
                    flow,
                    reason,
                )


    # ========================================================
    # PRINT FLOW
    # ========================================================

    @staticmethod
    def print_flow(
        flow: LiveFlow,
        reason: str,
    ) -> None:

        s = flow.summary()

        protocol_name = (
            "TCP"
            if s["protocol"] == 6
            else "UDP"
        )

        print()

        print("=" * 65)
        print("XSENTINEL LIVE FLOW")
        print("=" * 65)

        print(
            f"Source:      "
            f"{s['src_ip']}:{s['src_port']}"
        )

        print(
            f"Destination: "
            f"{s['dst_ip']}:{s['dst_port']}"
        )

        print(
            f"Protocol:    "
            f"{protocol_name}"
        )

        print(
            f"Packets:     "
            f"{s['total_packets']}"
        )

        print(
            f"Forward:     "
            f"{s['forward_packets']}"
        )

        print(
            f"Backward:    "
            f"{s['backward_packets']}"
        )

        print(
            f"Duration:    "
            f"{s['duration_seconds']} sec"
        )

        print(
            f"Completed:   "
            f"{reason}"
        )


    # ========================================================
    # SCAPY CALLBACK
    # ========================================================

    def _handle_packet(
        self,
        packet,
    ) -> None:

        # ----------------------------------------------------
        # Capture diagnostics
        # ----------------------------------------------------

        self.packet_count += 1

        if IP in packet:

            self.ip_packet_count += 1

            if TCP in packet:
                self.tcp_packet_count += 1

            elif UDP in packet:
                self.udp_packet_count += 1

        # ----------------------------------------------------
        # Process packet into bidirectional flow
        # ----------------------------------------------------

        self.process_packet(
            packet
        )

        # ----------------------------------------------------
        # Expire old flows
        # ----------------------------------------------------

        self.handle_expired_flows()


    # ========================================================
    # START CAPTURE
    # ========================================================

    def start(self) -> None:
        """
        Start live packet capture using AsyncSniffer.
        """

        if (
            self.sniffer is not None
            and self.sniffer.running
        ):
            return

        # Reset diagnostics for each capture session.

        self.packet_count = 0
        self.ip_packet_count = 0
        self.tcp_packet_count = 0
        self.udp_packet_count = 0

        print("=" * 65)
        print("XSENTINEL LIVE NETWORK MONITOR")
        print("=" * 65)

        print(
            f"Interface: {self.interface}"
        )

        print(
            f"Idle timeout: "
            f"{self.idle_timeout} seconds"
        )

        print(
            f"Closed-flow grace period: "
            f"{CLOSED_FLOW_GRACE_PERIOD} seconds"
        )

        print(
            "Mode: LIVE CAPTURE"
        )

        print()

        self.sniffer = AsyncSniffer(
            iface=self.interface,
            filter="ip",
            prn=self._handle_packet,
            store=False,
        )

        self.sniffer.start()

        print(
            "Live packet capture started."
        )


    # ========================================================
    # STOP CAPTURE
    # ========================================================

    def stop(self) -> None:
        """
        Stop live packet capture.
        """

        if self.sniffer is None:
            return

        if self.sniffer.running:

            print(
                "Stopping XSentinel "
                "live capture..."
            )

            self.sniffer.stop()

        self.sniffer = None

        print(
            "Live packet capture stopped."
        )


    # ========================================================
    # BLOCKING COMMAND-LINE RUNNER
    # ========================================================

    def run(self) -> None:
        """
        Backward-compatible blocking runner.

        Existing command-line tests can continue using run(),
        while FastAPI can use start()/stop().
        """

        self.start()

        try:

            while (
                self.sniffer is not None
                and self.sniffer.running
            ):

                # IMPORTANT:
                # Use handle_expired_flows(), not only
                # expire_idle_flows(), so expired flows are
                # forwarded to the callback.
                self.handle_expired_flows()

                time.sleep(1.0)

        except KeyboardInterrupt:

            print()

        finally:

            self.stop()