"""
XSentinel Live Observation Logger

Records predictions made on real network traffic so that
live behaviour can be evaluated before enabling containment.

This module performs NO firewall action.
"""

from __future__ import annotations

import csv
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# ============================================================
# PATH
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

LOG_DIR = ROOT / "backend" / "logs"

LOG_DIR.mkdir(
    parents=True,
    exist_ok=True,
)

LOG_FILE = (
    LOG_DIR
    / "live_observations.csv"
)


# ============================================================
# CSV COLUMNS
# ============================================================

FIELDS = [
    "timestamp_utc",

    "src_ip",
    "src_port",

    "dst_ip",
    "dst_port",

    "protocol",

    "duration_seconds",

    "total_packets",
    "forward_packets",
    "backward_packets",

    "completion_reason",

    "stage1",
    "stage1_malicious_confidence",

    "stage2",
    "stage2_confidence",

    "final_class",

    "risk_score",
    "risk_level",

    "response_action",
]


# ============================================================
# LOGGER
# ============================================================

class LiveObservationLogger:

    def __init__(
        self,
        log_file: Path = LOG_FILE,
    ):

        self.log_file = log_file

        self.total = 0

        self.benign = 0

        self.malicious = 0

        self.attack_counts = Counter()

        self.malicious_confidences = []

        self._prepare_file()


    # --------------------------------------------------------
    # CSV SETUP
    # --------------------------------------------------------

    def _prepare_file(self):

        if self.log_file.exists():
            return

        with self.log_file.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=FIELDS,
            )

            writer.writeheader()


    # --------------------------------------------------------
    # RECORD ONE PREDICTION
    # --------------------------------------------------------

    def record(
        self,
        result: dict[str, Any],
    ):

        metadata = result[
            "metadata"
        ]

        prediction = result[
            "prediction"
        ]

        risk = result[
            "risk"
        ]

        response = result[
            "response"
        ]

        confidence = float(
            prediction[
                "stage1_malicious_confidence"
            ]
        )

        row = {

            "timestamp_utc":
                datetime.now(
                    timezone.utc
                ).isoformat(),

            "src_ip":
                metadata["src_ip"],

            "src_port":
                metadata["src_port"],

            "dst_ip":
                metadata["dst_ip"],

            "dst_port":
                metadata["dst_port"],

            "protocol":
                metadata["protocol"],

            "duration_seconds":
                round(
                    float(
                        metadata[
                            "duration_seconds"
                        ]
                    ),
                    6,
                ),

            "total_packets":
                metadata[
                    "total_packets"
                ],

            "forward_packets":
                metadata[
                    "forward_packets"
                ],

            "backward_packets":
                metadata[
                    "backward_packets"
                ],

            "completion_reason":
                metadata[
                    "completion_reason"
                ],

            "stage1":
                prediction[
                    "stage1"
                ],

            "stage1_malicious_confidence":
                confidence,

            "stage2":
                prediction[
                    "stage2"
                ],

            "stage2_confidence":
                prediction[
                    "stage2_confidence"
                ],

            "final_class":
                prediction[
                    "final_class"
                ],

            "risk_score":
                risk[
                    "risk_score"
                ],

            "risk_level":
                risk[
                    "risk_level"
                ],

            "response_action":
                response[
                    "action"
                ],
        }


        with self.log_file.open(
            "a",
            newline="",
            encoding="utf-8",
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=FIELDS,
            )

            writer.writerow(
                row
            )


        # --------------------------------------------
        # Statistics
        # --------------------------------------------

        self.total += 1

        self.malicious_confidences.append(
            confidence
        )


        if (
            prediction["stage1"]
            == "Malicious"
        ):

            self.malicious += 1

            attack = (
                prediction["stage2"]
                or "Unknown"
            )

            self.attack_counts[
                attack
            ] += 1

        else:

            self.benign += 1


    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    def print_summary(self):

        print()
        print("=" * 72)
        print(
            "XSENTINEL LIVE OBSERVATION SUMMARY"
        )
        print("=" * 72)

        print(
            f"Total flows:      {self.total}"
        )

        print(
            f"Benign:           {self.benign}"
        )

        print(
            f"Malicious:        {self.malicious}"
        )


        if self.total > 0:

            benign_percent = (
                self.benign
                / self.total
                * 100
            )

            malicious_percent = (
                self.malicious
                / self.total
                * 100
            )

            print(
                f"Benign rate:      "
                f"{benign_percent:.2f}%"
            )

            print(
                f"Malicious rate:   "
                f"{malicious_percent:.2f}%"
            )


        if self.malicious_confidences:

            average_confidence = (
                sum(
                    self.malicious_confidences
                )
                / len(
                    self.malicious_confidences
                )
            )

            maximum_confidence = max(
                self.malicious_confidences
            )

            print(
                "Average malicious confidence: "
                f"{average_confidence:.6f}"
            )

            print(
                "Maximum malicious confidence: "
                f"{maximum_confidence:.6f}"
            )


        if self.attack_counts:

            print()
            print(
                "Predicted attack classes:"
            )

            for (
                attack,
                count,
            ) in (
                self.attack_counts
                .most_common()
            ):

                print(
                    f"  {attack}: {count}"
                )


        print()
        print(
            f"CSV log: {self.log_file}"
        )

        print("=" * 72)