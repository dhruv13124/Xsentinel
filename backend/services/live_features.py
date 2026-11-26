"""
XSentinel Live Feature Extraction - Stage 2

Converts a completed LiveFlow into the exact 40-feature
dictionary required by ml/predict_flow.py.

IMPORTANT:
    This stage extracts features only.
    It does NOT perform ML inference.
    It does NOT modify the firewall.

Timing units follow CICIDS/CICFlowMeter convention:
    microseconds.
"""

from __future__ import annotations

import math
import numpy as np

from backend.services.live_capture import LiveFlow


# ============================================================
# EXACT MODEL FEATURE CONTRACT
# ============================================================

FEATURES = [
    "Packet Length Mean",
    "Bwd Header Length",
    "Bwd Packet Length Max",
    "Init_Win_bytes_backward",
    "Fwd Packet Length Max",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Mean",
    "Max Packet Length",
    "Fwd Header Length",
    "Flow IAT Max",
    "Fwd IAT Std",
    "Flow Duration",
    "Packet Length Variance",
    "Init_Win_bytes_forward",
    "act_data_pkt_fwd",
    "Total Fwd Packets",
    "Flow IAT Std",
    "min_seg_size_forward",
    "Bwd Packets/s",
    "Bwd IAT Total",
    "Flow Packets/s",
    "Fwd IAT Mean",
    "Flow Bytes/s",
    "Flow IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Min",
    "Bwd IAT Max",
    "PSH Flag Count",
    "Fwd IAT Min",
    "Bwd Packet Length Min",
    "Flow IAT Min",
    "Min Packet Length",
    "Bwd IAT Mean",
    "Active Max",
    "Active Mean",
    "ACK Flag Count",
    "Active Min",
    "Fwd Packet Length Min",
    "Fwd PSH Flags",
    "Protocol",
]


# ============================================================
# HELPERS
# ============================================================

def safe_mean(values):
    if not values:
        return 0.0

    return float(np.mean(values))


def safe_std(values):
    """
    CICFlowMeter-style sample standard deviation.

    For fewer than 2 values, return zero.
    """
    if len(values) < 2:
        return 0.0

    return float(
        np.std(
            values,
            ddof=1,
        )
    )


def safe_variance(values):
    """
    Sample variance.
    """
    if len(values) < 2:
        return 0.0

    return float(
        np.var(
            values,
            ddof=1,
        )
    )


def safe_min(values):
    if not values:
        return 0.0

    return float(min(values))


def safe_max(values):
    if not values:
        return 0.0

    return float(max(values))


def inter_arrival_times(timestamps):
    """
    Convert timestamp differences from seconds
    to microseconds.
    """

    if len(timestamps) < 2:
        return []

    timestamps = sorted(timestamps)

    return [
        (timestamps[i] - timestamps[i - 1])
        * 1_000_000.0

        for i in range(
            1,
            len(timestamps),
        )
    ]


def initial_window(packets):
    """
    Return TCP window size from the first packet
    in the requested direction.

    CICIDS2017 commonly uses -1 when unavailable.
    """

    for packet in packets:

        if packet.tcp_window is not None:
            return float(
                packet.tcp_window
            )

    return -1.0


# ============================================================
# ACTIVE PERIODS
# ============================================================

def calculate_active_periods(
    timestamps,
    activity_timeout_us=5_000_000.0,
):
    """
    Calculate CICFlowMeter-style active periods.

    Active statistics are recorded only when an
    inactivity gap crosses the activity timeout.

    A flow that never crosses the threshold has
    no completed active period, therefore its
    Active Mean/Max/Min values remain zero.
    """

    if len(timestamps) < 2:
        return []

    timestamps = sorted(timestamps)

    active_periods = []

    active_start = timestamps[0]
    previous = timestamps[0]

    for current in timestamps[1:]:

        gap_us = (
            current - previous
        ) * 1_000_000.0

        if gap_us > activity_timeout_us:

            active_duration_us = (
                previous - active_start
            ) * 1_000_000.0

            active_periods.append(
                max(
                    active_duration_us,
                    0.0,
                )
            )

            active_start = current

        previous = current

    # IMPORTANT:
    # Do not automatically append the final period.
    #
    # CICIDS short flows that never cross the activity
    # timeout have Active Mean/Max/Min = 0.

    return active_periods


# ============================================================
# FEATURE EXTRACTOR
# ============================================================

def extract_features(
    flow: LiveFlow,
) -> dict[str, float]:

    forward = flow.forward_packets
    backward = flow.backward_packets

    all_packets = flow.packets

    if not all_packets:
        raise ValueError(
            "Cannot extract features "
            "from an empty flow."
        )

    # --------------------------------------------------------
    # TIMESTAMPS
    # --------------------------------------------------------

    all_timestamps = [
        p.timestamp
        for p in all_packets
    ]

    fwd_timestamps = [
        p.timestamp
        for p in forward
    ]

    bwd_timestamps = [
        p.timestamp
        for p in backward
    ]

    flow_iat = inter_arrival_times(
        all_timestamps
    )

    fwd_iat = inter_arrival_times(
        fwd_timestamps
    )

    bwd_iat = inter_arrival_times(
        bwd_timestamps
    )

    # --------------------------------------------------------
    # FLOW DURATION
    # --------------------------------------------------------

    flow_duration_us = max(
        (
            flow.last_seen
            - flow.start_time
        )
        * 1_000_000.0,
        0.0,
    )

    duration_seconds = (
        flow_duration_us
        / 1_000_000.0
    )

    # --------------------------------------------------------
    # PACKET LENGTHS
    # --------------------------------------------------------

    #
    # CICFlowMeter packet-length statistics are based on
    # packet payload lengths at the flow-meter level.
    #
    # We currently use transport payload length here.
    # This definition will be validated before inference.
    #

    fwd_lengths = [
        float(p.payload_length)
        for p in forward
    ]

    bwd_lengths = [
        float(p.payload_length)
        for p in backward
    ]

    all_lengths = (
        fwd_lengths
        + bwd_lengths
    )

    # --------------------------------------------------------
    # HEADER LENGTHS
    # --------------------------------------------------------

    fwd_header_total = sum(
        p.transport_header_length
        for p in forward
    )

    bwd_header_total = sum(
        p.transport_header_length
        for p in backward
    )

    # --------------------------------------------------------
    # BYTE / PACKET RATES
    # --------------------------------------------------------

    total_flow_bytes = sum(
        all_lengths
    )

    if duration_seconds > 0:

        flow_packets_per_second = (
            len(all_packets)
            / duration_seconds
        )

        flow_bytes_per_second = (
            total_flow_bytes
            / duration_seconds
        )

        bwd_packets_per_second = (
            len(backward)
            / duration_seconds
        )

    else:

        flow_packets_per_second = 0.0
        flow_bytes_per_second = 0.0
        bwd_packets_per_second = 0.0

    # --------------------------------------------------------
    # TCP FLAGS
    # --------------------------------------------------------

    # TCP PSH = bit 0x08
    # TCP ACK = bit 0x10

    psh_count = sum(
        1
        for p in all_packets
        if p.tcp_flags & 0x08
    )

    ack_count = sum(
        1
        for p in all_packets
        if p.tcp_flags & 0x10
    )

    fwd_psh_count = sum(
        1
        for p in forward
        if p.tcp_flags & 0x08
    )

    # --------------------------------------------------------
    # ACTIVE DATA PACKETS
    # --------------------------------------------------------

    act_data_pkt_fwd = sum(
        1
        for p in forward
        if p.payload_length > 0
    )

    # --------------------------------------------------------
    # MINIMUM FORWARD SEGMENT SIZE
    # --------------------------------------------------------

    #
    # CICFlowMeter's min_seg_size_forward corresponds to
    # minimum forward TCP segment/header-related size.
    #
    # For TCP we use the transport header component.
    # UDP has no TCP segment header equivalent.
    #

    fwd_segment_sizes = [
        p.transport_header_length
        for p in forward
        if p.transport_header_length > 0
    ]

    min_seg_size_forward = (
        safe_min(fwd_segment_sizes)
        if fwd_segment_sizes
        else 0.0
    )

    # --------------------------------------------------------
    # ACTIVE PERIODS
    # --------------------------------------------------------

    active_periods = (
        calculate_active_periods(
            all_timestamps
        )
    )

    # --------------------------------------------------------
    # FEATURE DICTIONARY
    # --------------------------------------------------------

    features = {

        "Packet Length Mean":
            safe_mean(all_lengths),

        "Bwd Header Length":
            float(bwd_header_total),

        "Bwd Packet Length Max":
            safe_max(bwd_lengths),

        "Init_Win_bytes_backward":
            initial_window(backward),

        "Fwd Packet Length Max":
            safe_max(fwd_lengths),

        "Total Length of Fwd Packets":
            float(sum(fwd_lengths)),

        "Fwd Packet Length Mean":
            safe_mean(fwd_lengths),

        "Max Packet Length":
            safe_max(all_lengths),

        "Fwd Header Length":
            float(fwd_header_total),

        "Flow IAT Max":
            safe_max(flow_iat),

        "Fwd IAT Std":
            safe_std(fwd_iat),

        "Flow Duration":
            float(flow_duration_us),

        "Packet Length Variance":
            safe_variance(all_lengths),

        "Init_Win_bytes_forward":
            initial_window(forward),

        "act_data_pkt_fwd":
            float(act_data_pkt_fwd),

        "Total Fwd Packets":
            float(len(forward)),

        "Flow IAT Std":
            safe_std(flow_iat),

        "min_seg_size_forward":
            float(min_seg_size_forward),

        "Bwd Packets/s":
            float(bwd_packets_per_second),

        "Bwd IAT Total":
            float(sum(bwd_iat)),

        "Flow Packets/s":
            float(flow_packets_per_second),

        "Fwd IAT Mean":
            safe_mean(fwd_iat),

        "Flow Bytes/s":
            float(flow_bytes_per_second),

        "Flow IAT Mean":
            safe_mean(flow_iat),

        "Bwd IAT Std":
            safe_std(bwd_iat),

        "Bwd IAT Min":
            safe_min(bwd_iat),

        "Bwd IAT Max":
            safe_max(bwd_iat),

        "PSH Flag Count":
            float(psh_count),

        "Fwd IAT Min":
            safe_min(fwd_iat),

        "Bwd Packet Length Min":
            safe_min(bwd_lengths),

        "Flow IAT Min":
            safe_min(flow_iat),

        "Min Packet Length":
            safe_min(all_lengths),

        "Bwd IAT Mean":
            safe_mean(bwd_iat),

        "Active Max":
            safe_max(active_periods),

        "Active Mean":
            safe_mean(active_periods),

        "ACK Flag Count":
            float(ack_count),

        "Active Min":
            safe_min(active_periods),

        "Fwd Packet Length Min":
            safe_min(fwd_lengths),

        "Fwd PSH Flags":
            float(fwd_psh_count),

        "Protocol":
            float(flow.protocol),
    }

    validate_features(
        features
    )

    return features


# ============================================================
# CONTRACT VALIDATION
# ============================================================

def validate_features(
    features: dict[str, float],
) -> None:

    missing = [
        name
        for name in FEATURES
        if name not in features
    ]

    extra = [
        name
        for name in features
        if name not in FEATURES
    ]

    if missing:

        raise ValueError(
            "Missing live features: "
            f"{missing}"
        )

    if extra:

        raise ValueError(
            "Unexpected live features: "
            f"{extra}"
        )

    if len(features) != 40:

        raise ValueError(
            "Expected exactly 40 features, "
            f"found {len(features)}."
        )

    for name in FEATURES:

        value = features[name]

        try:
            value = float(value)

        except (TypeError, ValueError):

            raise ValueError(
                f"{name} is not numeric: "
                f"{value}"
            )

        if not math.isfinite(value):

            raise ValueError(
                f"{name} contains "
                f"NaN/Inf: {value}"
            )


def print_features(
    features: dict[str, float],
) -> None:

    print()
    print("=" * 70)
    print(
        "XSENTINEL LIVE FEATURE VECTOR "
        f"({len(features)}/40)"
    )
    print("=" * 70)

    for index, name in enumerate(
        FEATURES,
        start=1,
    ):

        print(
            f"{index:02d}. "
            f"{name:<32} "
            f"{features[name]:.6f}"
        )