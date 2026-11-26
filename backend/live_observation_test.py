"""
XSentinel Live Observation Test

Collect normal real-world network flows and evaluate
how the CICIDS2017-trained model behaves on live traffic.

OBSERVATION ONLY.
NO BLOCKING.
NO SHAP/LIME.
"""

from backend.services.live_capture import (
    LiveFlowTracker,
)

from backend.services.live_inference import (
    predict_live_flow,
)

from backend.services.live_observation import (
    LiveObservationLogger,
)


logger = LiveObservationLogger()


def completed_flow(flow):

    try:

        result = predict_live_flow(
            flow,
            explain=False,
        )

        prediction = result[
            "prediction"
        ]

        risk = result[
            "risk"
        ]

        metadata = result[
            "metadata"
        ]


        # --------------------------------------------
        # Save observation
        # --------------------------------------------

        logger.record(
            result
        )


        # --------------------------------------------
        # Compact terminal output
        # --------------------------------------------

        print()

        print(
            f"[FLOW {logger.total:03d}] "
            f"{metadata['src_ip']}:"
            f"{metadata['src_port']}"
            " -> "
            f"{metadata['dst_ip']}:"
            f"{metadata['dst_port']}"
        )

        print(
            f"  Packets: "
            f"{metadata['total_packets']} "
            f"| Duration: "
            f"{metadata['duration_seconds']:.3f}s"
        )

        print(
            f"  Stage 1: "
            f"{prediction['stage1']} "
            f"| Malicious confidence: "
            f"{prediction['stage1_malicious_confidence']:.6f}"
        )


        if (
            prediction["stage1"]
            == "Malicious"
        ):

            print(
                f"  Stage 2: "
                f"{prediction['stage2']} "
                f"| Confidence: "
                f"{prediction['stage2_confidence']:.6f}"
            )


        print(
            f"  Final: "
            f"{prediction['final_class']} "
            f"| Risk: "
            f"{risk['risk_score']:.2f} "
            f"({risk['risk_level']})"
        )


    except Exception as exc:

        print()

        print(
            "[LIVE INFERENCE ERROR]"
        )

        print(
            f"{type(exc).__name__}: "
            f"{exc}"
        )


def main():

    tracker = LiveFlowTracker(
        interface="en0",
        idle_timeout=120.0,
        on_flow=completed_flow,
    )


    print()
    print("=" * 72)
    print(
        "XSENTINEL LIVE OBSERVATION SESSION"
    )
    print("=" * 72)

    print(
        "Purpose: Validate live predictions "
        "before containment."
    )

    print(
        "Target: 30-50 normal network flows."
    )

    print(
        "ML: ENABLED"
    )

    print(
        "SHAP/LIME: DISABLED"
    )

    print(
        "Firewall blocking: DISABLED"
    )

    print()

    print(
        "Browse normally while this runs."
    )

    print(
        "Press Ctrl+C after collecting "
        "30-50 flows."
    )

    print("=" * 72)
    print()


    try:

        tracker.run()

    except KeyboardInterrupt:

        print()
        print(
            "\nObservation stopped."
        )

    finally:

        logger.print_summary()


if __name__ == "__main__":
    main()