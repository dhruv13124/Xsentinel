from __future__ import annotations

import sqlite3

import db
from config import DATABASE_PATH
from services.response import handle_detection
from services.risk import compute_risk


def reset_db() -> None:
    """
    Reset the development/test SQLite database.

    NOTE:
    This test file operates on DATABASE_PATH, so run it only against the
    development/test database used by this project.
    """
    if DATABASE_PATH.exists():
        DATABASE_PATH.unlink()

    db.init_db()


def test_benign_risk() -> None:
    risk = compute_risk(
        predicted_label="Benign",
        p_malicious=0.01,
        p_class=None,
    )

    assert risk["risk_score"] == 0
    assert risk["risk_level"] == "LOW"
    assert risk["attack_severity"] == 0


def test_ddos_critical_risk() -> None:
    risk = compute_risk(
        predicted_label="DDoS",
        p_malicious=1.0,
        p_class=1.0,
    )

    # 30% detection confidence
    # + 30% classification confidence
    # + 40% severity (80)
    #
    # 30 + 30 + 32 = 92
    assert risk["risk_score"] == 92.0
    assert risk["risk_level"] == "CRITICAL"
    assert risk["attack_severity"] == 80


def test_dos_critical_risk() -> None:
    risk = compute_risk(
        predicted_label="DoS",
        p_malicious=1.0,
        p_class=1.0,
    )

    # 30 + 30 + (75 * 0.40)
    # = 90
    assert risk["risk_score"] == 90.0
    assert risk["risk_level"] == "CRITICAL"
    assert risk["attack_severity"] == 75


def test_port_scan_risk() -> None:
    risk = compute_risk(
        predicted_label="Port Scan",
        p_malicious=0.95,
        p_class=0.95,
    )

    # 28.5 + 28.5 + 14 = 71
    assert risk["risk_score"] == 71.0
    assert risk["risk_level"] == "VERY HIGH"
    assert risk["attack_severity"] == 35


def test_benign_flow_is_logged_without_incident() -> None:
    reset_db()

    result = handle_detection(
        flow_uid="flow-benign",
        meta={
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
        },
        predicted_label="Benign",
        confidence=0.99,
        true_label="Benign",
        p_malicious=0.01,
        p_class=None,
        simulated_block=False,
    )

    assert result["risk_score"] == 0.0
    assert result["risk_level"] == "LOW"

    assert result["risk"]["risk_score"] == 0
    assert result["risk"]["risk_level"] == "LOW"

    assert result["response"]["action"] == "LOG"
    assert result["response"]["containment_recommended"] is False

    assert result["incident_id"] is None

    assert db.list_incidents() == []
    assert db.list_blocked_ips() == []


def test_critical_replay_creates_incident_but_not_block() -> None:
    """
    Held-out replay may produce a CRITICAL containment recommendation,
    but it must not create a simulated blocked-IP record when
    simulated_block=False.
    """

    reset_db()

    result = handle_detection(
        flow_uid="flow-ddos-replay",
        meta={
            "src_ip": None,
            "dst_ip": None,
            "src_port": 0,
            "dst_port": 0,
            "protocol": 6,
        },
        predicted_label="DDoS",
        confidence=1.0,
        true_label="DDoS",
        p_malicious=1.0,
        p_class=1.0,
        simulated_block=False,
    )

    assert result["risk_score"] == 92.0
    assert result["risk_level"] == "CRITICAL"

    assert result["response"]["action"] == "CONTAINMENT_RECOMMENDED"
    assert result["response"]["containment_recommended"] is True

    # Detection should still become an incident.
    incidents = db.list_incidents()
    assert len(incidents) == 1
    assert incidents[0]["attack_type"] == "DDoS"
    assert incidents[0]["risk_score"] == 92.0

    # Replay must NOT create a containment/block record.
    assert db.list_blocked_ips() == []


def test_simulated_block_is_explicitly_simulated() -> None:
    """
    Tests the legacy DB-only simulated containment path.

    This does NOT represent a macOS PF firewall operation.
    """

    reset_db()

    result = handle_detection(
        flow_uid="flow-ddos-simulation",
        meta={
            "src_ip": "8.8.8.8",
            "dst_ip": "10.0.0.2",
        },
        predicted_label="DDoS",
        confidence=1.0,
        true_label="DDoS",
        p_malicious=1.0,
        p_class=1.0,
        simulated_block=True,
    )

    assert result["response"]["containment_recommended"] is True

    blocked = db.list_blocked_ips()

    assert len(blocked) == 1
    assert blocked[0]["ip"] == "8.8.8.8"

    # This database record is simulation only.
    assert bool(blocked[0]["simulated"]) is True


def test_flows_table_has_required_fields() -> None:
    reset_db()

    with sqlite3.connect(DATABASE_PATH) as conn:
        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(flows)"
            ).fetchall()
        }

    required_columns = {
        "flow_uid",
        "flow_id_orig",
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "true_label",
        "p_malicious",
        "stage1_threshold",
        "predicted_class",
        "p_class",
        "correct",
        "confidence",
        "risk_score",
        "risk_level",
        "action_taken",
        "model_version",
        "config_hash",
    }

    assert required_columns <= columns


if __name__ == "__main__":
    test_benign_risk()
    test_ddos_critical_risk()
    test_dos_critical_risk()
    test_port_scan_risk()
    test_benign_flow_is_logged_without_incident()
    test_critical_replay_creates_incident_but_not_block()
    test_simulated_block_is_explicitly_simulated()
    test_flows_table_has_required_fields()

    print("ALL RISK + RESPONSE TESTS PASSED")