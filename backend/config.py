import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ML_ART = ROOT / "ml" / "artifacts"
ML_PROC = ROOT / "ml" / "data" / "processed"

STAGE1_THRESHOLD = 0.5
MODEL_VERSION = "stage1_rf_stage2_rf"


# ============================================================
# FIREWALL / CONTAINMENT SAFETY CONFIGURATION
# ============================================================

# MASTER SAFETY SWITCH.
#
# False:
#   XSentinel MUST NOT perform any real firewall modification.
#
# True:
#   Real firewall enforcement may be considered by the future
#   firewall adapter, but all other containment safety checks
#   must still pass.
#
# KEEP THIS FALSE while developing/testing.
FIREWALL_BLOCKING_ENABLED = False


# Temporary containment lifetime.
TEMPORARY_BLOCK_DURATION_SECONDS = 300


# ============================================================
# RISK CONFIGURATION
# ============================================================

# Severity weights S by attack class (0-1)
SEVERITY_WEIGHTS: dict[str, float] = {
    "BENIGN": 0.0,
    "DoS": 0.85,
    "DoS Hulk": 0.85,
    "DDoS": 0.9,
    "Port Scan": 0.4,
    "PortScan": 0.4,
    "Web Attack": 0.7,
    "Web Attack – Brute Force": 0.7,
    "FTP/SSH Brute Force": 0.65,
    "FTP-Patator": 0.65,
    "SSH-Patator": 0.65,
    "Botnet": 0.85,
    "Bot": 0.85,
    "Infiltration": 0.95,
    "Heartbleed": 0.95,
}

DEFAULT_SEVERITY = 0.6

RISK_S_WEIGHT = 0.6
RISK_C_WEIGHT = 0.4


# Risk level cutoffs on R (0-100):
# <40 Low
# 40-64 Medium
# 65-84 High
# >=85 Critical
RISK_LEVEL_MEDIUM = 40
RISK_LEVEL_HIGH = 65
RISK_LEVEL_CRITICAL = 85


# ============================================================
# DATABASE
# ============================================================

DATABASE_PATH = Path(
    os.environ.get(
        "XSENTINEL_DATABASE_PATH",
        str(Path(__file__).resolve().parent / "xsentinel.db"),
    )
)


# ============================================================
# STREAMING
# ============================================================

STREAM_INTERVAL_MS = 800