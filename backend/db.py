from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from config import DATABASE_PATH


# ============================================================
# DATABASE CONNECTION
# ============================================================

def _connect() -> sqlite3.Connection:

    conn = sqlite3.connect(
        DATABASE_PATH,
        check_same_thread=False,
    )

    conn.row_factory = sqlite3.Row

    return conn


@contextmanager
def get_db():

    conn = _connect()

    try:

        yield conn

        conn.commit()

    finally:

        conn.close()


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def init_db() -> None:

    with get_db() as conn:

        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_uid TEXT UNIQUE,
                flow_id_orig TEXT,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                true_label TEXT,
                p_malicious REAL,
                stage1_threshold REAL,
                predicted_class TEXT,
                p_class REAL,
                correct INTEGER,
                confidence REAL,
                risk_score REAL,
                risk_level TEXT,
                action_taken TEXT,
                model_version TEXT,
                config_hash TEXT,
                created_at TEXT
            );


            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_uid TEXT,
                attack_type TEXT,
                severity REAL,
                risk_score REAL,
                status TEXT DEFAULT 'open',
                details TEXT,
                created_at TEXT
            );


            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE,
                reason TEXT,
                simulated INTEGER DEFAULT 1,
                created_at TEXT
            );


            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT,
                body TEXT,
                level TEXT,
                read INTEGER DEFAULT 0,
                created_at TEXT
            );


            CREATE TABLE IF NOT EXISTS containment_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                block_id TEXT,

                ip_address TEXT NOT NULL,

                attack_label TEXT,

                risk_score REAL,

                risk_level TEXT,

                event_type TEXT NOT NULL,

                reason TEXT,

                mode TEXT NOT NULL DEFAULT 'SIMULATION',

                firewall_enabled INTEGER NOT NULL DEFAULT 0,

                blocked INTEGER NOT NULL DEFAULT 0,

                created_at TEXT NOT NULL,

                expires_at TEXT,

                released_at TEXT,

                release_reason TEXT,

                details TEXT
            );


            CREATE INDEX IF NOT EXISTS
            idx_containment_audit_ip
            ON containment_audit(ip_address);


            CREATE INDEX IF NOT EXISTS
            idx_containment_audit_block_id
            ON containment_audit(block_id);


            CREATE INDEX IF NOT EXISTS
            idx_containment_audit_event_type
            ON containment_audit(event_type);
            """
        )


        # ----------------------------------------------------
        # Existing flows-table migrations
        # ----------------------------------------------------

        existing = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(flows)"
            ).fetchall()
        }


        migrations = {

            "flow_id_orig":
                "ALTER TABLE flows "
                "ADD COLUMN flow_id_orig TEXT",

            "p_malicious":
                "ALTER TABLE flows "
                "ADD COLUMN p_malicious REAL",

            "stage1_threshold":
                "ALTER TABLE flows "
                "ADD COLUMN stage1_threshold REAL",

            "predicted_class":
                "ALTER TABLE flows "
                "ADD COLUMN predicted_class TEXT",

            "p_class":
                "ALTER TABLE flows "
                "ADD COLUMN p_class REAL",

            "correct":
                "ALTER TABLE flows "
                "ADD COLUMN correct INTEGER",

            "action_taken":
                "ALTER TABLE flows "
                "ADD COLUMN action_taken TEXT",

            "model_version":
                "ALTER TABLE flows "
                "ADD COLUMN model_version TEXT",

            "config_hash":
                "ALTER TABLE flows "
                "ADD COLUMN config_hash TEXT",
        }


        for column, statement in migrations.items():

            if column not in existing:

                conn.execute(
                    statement
                )


# ============================================================
# TIME
# ============================================================

def utc_now() -> str:

    return (
        datetime.now(
            timezone.utc
        ).isoformat()
    )


# ============================================================
# FLOW STORAGE
# ============================================================

def insert_flow(
    row: dict[str, Any],
) -> None:

    with get_db() as conn:

        conn.execute(
            """
            INSERT OR REPLACE INTO flows
            (
                flow_uid,
                flow_id_orig,
                timestamp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                true_label,
                p_malicious,
                stage1_threshold,
                predicted_class,
                p_class,
                correct,
                confidence,
                risk_score,
                risk_level,
                action_taken,
                model_version,
                config_hash,
                created_at
            )
            VALUES (
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?
            )
            """,
            (
                row.get("flow_uid"),
                row.get("flow_id_orig"),
                row.get("timestamp"),
                row.get("src_ip"),
                row.get("dst_ip"),
                row.get("src_port"),
                row.get("dst_port"),
                row.get("true_label"),
                row.get("p_malicious"),
                row.get("stage1_threshold"),
                row.get("predicted_class"),
                row.get("p_class"),

                None
                if row.get("correct") is None
                else int(
                    bool(
                        row.get("correct")
                    )
                ),

                row.get("confidence"),
                row.get("risk_score"),
                row.get("risk_level"),
                row.get("action_taken"),
                row.get("model_version"),
                row.get("config_hash"),
                utc_now(),
            ),
        )


# ============================================================
# INCIDENTS
# ============================================================

def insert_incident(
    flow_uid: str,
    attack_type: str,
    severity: float,
    risk_score: float,
    details: dict,
) -> int:

    with get_db() as conn:

        cur = conn.execute(
            """
            INSERT INTO incidents
            (
                flow_uid,
                attack_type,
                severity,
                risk_score,
                status,
                details,
                created_at
            )
            VALUES (?,?,?,?,?,?,?)
            """,
            (
                flow_uid,
                attack_type,
                severity,
                risk_score,
                "open",
                json.dumps(details),
                utc_now(),
            ),
        )

        return int(
            cur.lastrowid
        )


def list_incidents(
    limit: int = 100,
) -> list[dict]:

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM incidents
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ============================================================
# LEGACY BLOCKED-IP STORAGE
#
# This is retained for compatibility with the existing
# dashboard/API.
#
# It is NOT proof of a real operating-system firewall rule.
# ============================================================

def block_ip(
    ip: str,
    reason: str,
    simulated: bool = True,
) -> None:

    with get_db() as conn:

        conn.execute(
            """
            INSERT OR IGNORE INTO blocked_ips
            (
                ip,
                reason,
                simulated,
                created_at
            )
            VALUES (?,?,?,?)
            """,
            (
                ip,
                reason,
                1 if simulated else 0,
                utc_now(),
            ),
        )


def list_blocked_ips() -> list[dict]:

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM blocked_ips
            ORDER BY id DESC
            """
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ============================================================
# NOTIFICATIONS
# ============================================================

def add_notification(
    title: str,
    body: str,
    level: str = "info",
) -> None:

    with get_db() as conn:

        conn.execute(
            """
            INSERT INTO notifications
            (
                title,
                body,
                level,
                read,
                created_at
            )
            VALUES (?,?,?,?,?)
            """,
            (
                title,
                body,
                level,
                0,
                utc_now(),
            ),
        )


def list_notifications(
    limit: int = 50,
) -> list[dict]:

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM notifications
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ============================================================
# RECENT FLOWS
# ============================================================

def recent_flows(
    limit: int = 100,
) -> list[dict]:

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM flows
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ============================================================
# DURABLE CONTAINMENT AUDIT
# ============================================================

def insert_containment_audit(
    *,
    block_id: str | None,
    ip_address: str,
    attack_label: str | None,
    risk_score: float | None,
    risk_level: str | None,
    event_type: str,
    reason: str | None,
    mode: str = "SIMULATION",
    firewall_enabled: bool = False,
    blocked: bool = False,
    created_at: str | None = None,
    expires_at: str | None = None,
    released_at: str | None = None,
    release_reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> int:

    """
    Persist a containment lifecycle event.

    Examples:
        BLOCKED_SIMULATION
        DUPLICATE
        RELEASED
        EXPIRED

    This table is an audit trail.

    A row with mode=SIMULATION does NOT represent a real
    operating-system firewall modification.
    """

    with get_db() as conn:

        cur = conn.execute(
            """
            INSERT INTO containment_audit
            (
                block_id,
                ip_address,
                attack_label,
                risk_score,
                risk_level,
                event_type,
                reason,
                mode,
                firewall_enabled,
                blocked,
                created_at,
                expires_at,
                released_at,
                release_reason,
                details
            )
            VALUES (
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?
            )
            """,
            (
                block_id,
                ip_address,
                attack_label,
                risk_score,
                risk_level,
                event_type,
                reason,
                mode,
                1 if firewall_enabled else 0,
                1 if blocked else 0,
                created_at or utc_now(),
                expires_at,
                released_at,
                release_reason,

                json.dumps(
                    details or {},
                    default=str,
                ),
            ),
        )

        return int(
            cur.lastrowid
        )


def list_containment_audit(
    limit: int = 200,
) -> list[dict]:

    limit = max(
        1,
        min(
            int(limit),
            1000,
        ),
    )

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM containment_audit
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()


    result: list[dict] = []


    for row in rows:

        item = dict(row)

        raw_details = item.get(
            "details"
        )

        if raw_details:

            try:

                item["details"] = (
                    json.loads(
                        raw_details
                    )
                )

            except (
                json.JSONDecodeError,
                TypeError,
            ):

                pass


        item["firewall_enabled"] = bool(
            item.get(
                "firewall_enabled"
            )
        )

        item["blocked"] = bool(
            item.get(
                "blocked"
            )
        )

        result.append(
            item
        )


    return result