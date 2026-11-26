"""
XSentinel Real Network ML Test

Captures real network traffic, constructs completed flows,
extracts the 40 selected features, and runs the deployed
XSentinel ML pipeline.

OBSERVATION ONLY.
NO FIREWALL ACTION.
"""

from backend.services.live_capture import (
    LiveFlowTracker,
)

from backend.services.live_inference import (
    predict_live_flow,
    print_live_prediction,
)


def completed_flow(flow):

    print()

    print("#" * 72)
    print(
        "COMPLETED FLOW -> ML INFERENCE"
    )
    print("#" * 72)

    try:

        result = predict_live_flow(
            flow,
            explain=False,
        )

        print_live_prediction(
            result
        )

    except Exception as exc:

        print()
        print(
            "LIVE INFERENCE FAILED"
        )

        print(
            f"{type(exc).__name__}: "
            f"{exc}"
        )


if __name__ == "__main__":

    tracker = LiveFlowTracker(
        interface="en0",
        idle_timeout=120.0,
        on_flow=completed_flow,
    )

    tracker.run()