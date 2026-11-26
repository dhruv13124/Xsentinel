"""
XSentinel LiveStreamService integrated containment safety test.

Purpose:
    Verify the ACTUAL LiveStreamService._process_flow() wiring.

The test proves that a PF DRY-RUN plan is generated only when
the complete containment policy allows the remote endpoint.

Cases:
    1. INBOUND + CRITICAL + public IP -> PF dry-run plan
    2. OUTBOUND + CRITICAL            -> no PF plan
    3. INBOUND + private IP           -> no PF plan
    4. INBOUND + protected gateway    -> no PF plan
    5. INBOUND + protected DNS        -> no PF plan
    6. UNRESOLVED endpoint            -> no PF plan
    7. Benign                         -> no PF plan

IMPORTANT:
    - No packet capture.
    - No pfctl.
    - No firewall modification.
    - No real IP blocking.
"""

from unittest.mock import patch

from services.live_capture import (
    LiveFlow,
    PacketInfo,
)

from services.live_stream import (
    LiveStreamService,
)


# ============================================================
# FAKE INFERENCE ENGINE
# ============================================================

class FakeInferenceEngine:

    def __init__(
        self,
        malicious: bool,
    ) -> None:

        self.malicious = malicious


    def predict(
        self,
        features,
    ):

        if self.malicious:

            return {
                "predicted_label": "DDoS",

                "confidence": 0.99,

                "p_malicious": 0.99,

                "p_class": 0.99,

                "stage1": {
                    "label": "Malicious",
                    "confidence": 0.99,
                },

                "stage2": {
                    "label": "DDoS",
                    "confidence": 0.99,
                },

                "risk": {
                    "risk_score": 95.0,
                    "risk_level": "CRITICAL",
                },

                "response": {
                    "containment_recommended": True,
                    "mode": "SIMULATION",
                },
            }

        return {
            "predicted_label": "Benign",

            "confidence": 0.99,

            "p_malicious": 0.01,

            "p_class": None,

            "stage1": {
                "label": "Benign",
                "confidence": 0.99,
            },

            "stage2": None,

            "risk": {
                "risk_score": 0.0,
                "risk_level": "LOW",
            },

            "response": {
                "containment_recommended": False,
                "mode": "SIMULATION",
            },
        }


    def predict_full(
        self,
        features,
        explain=False,
    ):

        # We do not need to test SHAP/LIME here.
        # This test is specifically for containment wiring.

        return {
            "explanation": {
                "stage1": None,
                "stage2": None,
            }
        }


# ============================================================
# NETWORK STATE
# ============================================================

class FakeNetworkState:

    def __init__(self):

        self.local_ipv4 = (
            "192.168.0.198"
        )

        self.default_gateway = (
            "192.168.0.1"
        )

        self.dns_servers = (
            "192.168.0.1",
            "9.9.9.9",
        )

        self.protected_ips = {
            "127.0.0.1",
            "::1",
            self.local_ipv4,
            self.default_gateway,
            "9.9.9.9",
        }


# ============================================================
# FLOW FACTORY
# ============================================================

def make_flow(
    src_ip: str,
    dst_ip: str,
    src_port: int = 50000,
    dst_port: int = 443,
) -> LiveFlow:

    """
    Construct a small synthetic LiveFlow.

    The first observed endpoint ordering remains unchanged.
    Endpoint identity is independently determined by
    LiveStreamService.
    """

    start = 1000.0

    flow = LiveFlow(
        src_ip=src_ip,
        src_port=src_port,

        dst_ip=dst_ip,
        dst_port=dst_port,

        protocol=6,

        start_time=start,
        last_seen=start + 0.1,
    )


    # --------------------------------------------------------
    # Synthetic packet information
    #
    # Enough for LiveFlow metadata/properties.
    # Feature extraction itself is patched in this test.
    # --------------------------------------------------------

    flow.packets = [

        PacketInfo(
            timestamp=start,
            direction="forward",

            packet_length=60,
            ip_header_length=20,
            transport_header_length=20,
            payload_length=20,

            tcp_flags=0x02,
            tcp_window=65535,
        ),

        PacketInfo(
            timestamp=start + 0.1,
            direction="backward",

            packet_length=60,
            ip_header_length=20,
            transport_header_length=20,
            payload_length=20,

            tcp_flags=0x10,
            tcp_window=65535,
        ),
    ]

    return flow


# ============================================================
# SERVICE FACTORY
# ============================================================

def make_service(
    malicious: bool,
) -> LiveStreamService:

    service = LiveStreamService(
        inference=FakeInferenceEngine(
            malicious=malicious
        ),
        interface="en0",
    )

    service.network_state = (
        FakeNetworkState()
    )

    service.protected_ips = set(
        service.network_state.protected_ips
    )

    return service


# ============================================================
# COMMON ASSERTIONS
# ============================================================

def assert_no_real_firewall(
    event,
):

    containment = event[
        "containment"
    ]

    assert (
        containment[
            "blocking_enabled"
        ]
        is False
    )

    assert (
        containment[
            "firewall_enabled"
        ]
        is False
    )

    assert (
        containment[
            "firewall_executed"
        ]
        is False
    )

    assert (
        containment[
            "blocked"
        ]
        is False
    )

    assert (
        containment[
            "firewall_adapter_mode"
        ]
        == "DRY_RUN"
    )

    assert (
        containment[
            "firewall_execution_allowed"
        ]
        is False
    )


# ============================================================
# RUN TESTS
# ============================================================

def main():

    # --------------------------------------------------------
    # _process_flow requires a valid 40-feature dictionary.
    #
    # Feature extraction is already tested separately, so this
    # integration test patches it with a deterministic object.
    #
    # validate_features is also patched because this test is
    # testing containment routing, not the feature contract.
    # --------------------------------------------------------

    fake_features = {
        "test_feature": 1.0
    }


    with (
        patch(
            "services.live_stream.extract_features",
            return_value=fake_features,
        ),
        patch(
            "services.live_stream.validate_features",
            return_value=None,
        ),
    ):


        # ====================================================
        # 1. SAFE INBOUND PUBLIC CRITICAL FLOW
        # ====================================================

        print(
            "\n1. INBOUND + CRITICAL + PUBLIC"
        )

        service = make_service(
            malicious=True
        )

        flow = make_flow(
            src_ip="8.8.8.8",
            dst_ip="192.168.0.198",
            src_port=44444,
            dst_port=443,
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "connection_direction"
            ]
            == "INBOUND"
        )

        assert (
            containment[
                "target_ip"
            ]
            == "8.8.8.8"
        )

        assert (
            containment[
                "recommended"
            ]
            is True
        )

        assert (
            containment[
                "eligible"
            ]
            is True
        )

        assert (
            containment[
                "simulated_block_created"
            ]
            is True
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is not None
        )

        assert (
            containment[
                "firewall_plan"][
                "action"
            ]
            == "BLOCK"
        )

        assert (
            containment[
                "firewall_plan"][
                "target_ip"
            ]
            == "8.8.8.8"
        )

        assert (
            containment[
                "firewall_plan"][
                "executed"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"][
                "blocked"
            ]
            is False
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 2. OUTBOUND CRITICAL FLOW
        # ====================================================

        print(
            "\n2. OUTBOUND + CRITICAL"
        )

        service = make_service(
            malicious=True
        )

        flow = make_flow(
            src_ip="192.168.0.198",
            dst_ip="1.1.1.1",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "connection_direction"
            ]
            == "OUTBOUND"
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert (
            containment[
                "simulated_block_created"
            ]
            is False
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 3. PRIVATE INBOUND ENDPOINT
        # ====================================================

        print(
            "\n3. INBOUND + PRIVATE IP"
        )

        service = make_service(
            malicious=True
        )

        flow = make_flow(
            src_ip="192.168.0.50",
            dst_ip="192.168.0.198",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 4. PROTECTED GATEWAY
        # ====================================================

        print(
            "\n4. INBOUND + PROTECTED GATEWAY"
        )

        service = make_service(
            malicious=True
        )

        flow = make_flow(
            src_ip="192.168.0.1",
            dst_ip="192.168.0.198",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 5. PROTECTED PUBLIC DNS
        # ====================================================

        print(
            "\n5. INBOUND + PROTECTED DNS"
        )

        service = make_service(
            malicious=True
        )

        flow = make_flow(
            src_ip="9.9.9.9",
            dst_ip="192.168.0.198",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 6. UNRESOLVED ENDPOINT
        # ====================================================

        print(
            "\n6. UNRESOLVED ENDPOINT"
        )

        service = make_service(
            malicious=True
        )

        # Neither endpoint belongs to this machine.
        flow = make_flow(
            src_ip="8.8.8.8",
            dst_ip="1.1.1.1",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            containment[
                "endpoint_resolved"
            ]
            is False
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert_no_real_firewall(
            event
        )


        # ====================================================
        # 7. BENIGN INBOUND FLOW
        # ====================================================

        print(
            "\n7. BENIGN INBOUND"
        )

        service = make_service(
            malicious=False
        )

        flow = make_flow(
            src_ip="8.8.8.8",
            dst_ip="192.168.0.198",
        )

        event = service._process_flow(
            flow
        )

        containment = event[
            "containment"
        ]

        print(
            containment
        )

        assert (
            event[
                "predicted_label"
            ]
            == "Benign"
        )

        assert (
            containment[
                "recommended"
            ]
            is False
        )

        assert (
            containment[
                "eligible"
            ]
            is False
        )

        assert (
            containment[
                "firewall_plan"
            ]
            is None
        )

        assert (
            containment[
                "simulated_block_created"
            ]
            is False
        )

        assert_no_real_firewall(
            event
        )


    # ========================================================
    # SUCCESS
    # ========================================================

    print(
        "\n"
        "ALL LIVESTREAM CONTAINMENT SAFETY "
        "TESTS PASSED"
    )

    print(
        "\n"
        "PF remains DRY_RUN. "
        "No firewall operation was executed."
    )


if __name__ == "__main__":
    main()