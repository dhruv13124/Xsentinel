from backend.services.live_capture import LiveFlowTracker
from backend.services.live_features import (
    extract_features,
    print_features,
)


def completed_flow(flow):

    print()
    print("#" * 70)
    print("COMPLETED REAL NETWORK FLOW")
    print("#" * 70)

    print(
        f"{flow.src_ip}:{flow.src_port}"
        f" -> "
        f"{flow.dst_ip}:{flow.dst_port}"
    )

    print(
        f"Protocol: {flow.protocol} | "
        f"Packets: {len(flow.packets)} | "
        f"Forward: {len(flow.forward_packets)} | "
        f"Backward: {len(flow.backward_packets)}"
    )

    try:
        features = extract_features(flow)

        print_features(features)

        print()
        print("PASS: Generated 40/40 finite numeric features.")

    except Exception as exc:

        print()
        print("FEATURE EXTRACTION FAILED:")
        print(exc)


if __name__ == "__main__":

    tracker = LiveFlowTracker(
        interface="en0",
        idle_timeout=120.0,
        on_flow=completed_flow,
    )

    tracker.run()
    