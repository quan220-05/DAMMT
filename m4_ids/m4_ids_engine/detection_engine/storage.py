"""
SQLite Persistent State Store for Module 4 Detection Engine.
Ensures container statelessness across restarts by persisting alerts, stats counters,
active blocks (with exact timestamps/TTLs), and block audit history to ./data.
"""

import copy
import json
import os
import sqlite3
import time
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List


class IDSStateStore:
    """Thread-safe write-through SQLite storage for Module 4 IDS runtime state."""

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self._is_file_backed = db_path != ":memory:"
        self._lock = RLock()
        self._closed = False
        self.journal_mode = "memory"

        if self._is_file_backed:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._configure_and_init()

    @property
    def is_file_backed(self) -> bool:
        return self._is_file_backed

    @classmethod
    def from_env(cls) -> "IDSStateStore":
        """Resolve DB location from IDS_DB_PATH -> IDS_DATA_DIR/ids_state.db -> :memory:."""
        explicit_db = os.getenv("IDS_DB_PATH", "").strip()
        if explicit_db:
            return cls(explicit_db)
        data_dir = os.getenv("IDS_DATA_DIR", "").strip()
        if data_dir:
            return cls(os.path.join(data_dir, "ids_state.db"))
        return cls(":memory:")

    def _configure_and_init(self) -> None:
        with self._lock:
            if self._is_file_backed:
                preferred = os.getenv("IDS_SQLITE_JOURNAL_MODE", "WAL").strip().upper() or "WAL"
                try:
                    row = self._conn.execute(f"PRAGMA journal_mode={preferred};").fetchone()
                    self.journal_mode = str(row[0]).lower() if row else preferred.lower()
                except sqlite3.OperationalError:
                    row = self._conn.execute("PRAGMA journal_mode=DELETE;").fetchone()
                    self.journal_mode = str(row[0]).lower() if row else "delete"
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS stats_counters (
                    key   TEXT PRIMARY KEY,
                    value INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id      TEXT NOT NULL,
                    timestamp     TEXT NOT NULL,
                    client_ip     TEXT NOT NULL,
                    attack_type   TEXT NOT NULL,
                    rule_id       TEXT NOT NULL,
                    rule_name     TEXT NOT NULL,
                    severity      TEXT NOT NULL,
                    description   TEXT NOT NULL,
                    blocked       INTEGER NOT NULL DEFAULT 0,
                    evidence_json TEXT NOT NULL,
                    geo_json      TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_seq_desc ON alerts(seq DESC);

                CREATE TABLE IF NOT EXISTS active_blocks (
                    ip               TEXT PRIMARY KEY,
                    attack_type      TEXT NOT NULL,
                    severity         TEXT NOT NULL,
                    rule_id          TEXT NOT NULL,
                    reason           TEXT NOT NULL,
                    evidence_json    TEXT NOT NULL,
                    duration_seconds INTEGER NOT NULL,
                    blocked_at       REAL NOT NULL,
                    expires_at       REAL
                );

                CREATE TABLE IF NOT EXISTS block_history (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip          TEXT NOT NULL,
                    action      TEXT NOT NULL DEFAULT 'BLOCK',
                    reason      TEXT NOT NULL,
                    recorded_at REAL NOT NULL,
                    entry_json  TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_block_history_id_desc ON block_history(id DESC);
                """
            )
            self._conn.commit()

    def _stats_rows(self, stats: Dict[str, Any]) -> List[tuple]:
        rows = [
            ("total_requests", int(stats.get("total_requests", 0))),
            ("total_attacks", int(stats.get("total_attacks", 0))),
        ]
        for atk_type, count in (stats.get("attacks_by_type") or {}).items():
            rows.append((f"type:{atk_type}", int(count)))
        for severity, count in (stats.get("attacks_by_severity") or {}).items():
            rows.append((f"severity:{severity}", int(count)))
        return rows

    def load_stats(self, default_stats: Dict[str, Any]) -> Dict[str, Any]:
        result = copy.deepcopy(default_stats)
        with self._lock:
            if self._closed:
                return result
            rows = self._conn.execute("SELECT key, value FROM stats_counters").fetchall()
        for row in rows:
            key = row["key"]
            value = int(row["value"])
            if key in ("total_requests", "total_attacks"):
                result[key] = value
            elif key.startswith("type:"):
                atk_type = key[len("type:"):]
                result.setdefault("attacks_by_type", {})[atk_type] = value
            elif key.startswith("severity:"):
                sev = key[len("severity:"):]
                result.setdefault("attacks_by_severity", {})[sev] = value
        return result

    def save_stats(self, stats: Dict[str, Any]) -> None:
        rows = self._stats_rows(stats)
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.executemany(
                    "INSERT INTO stats_counters (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    rows,
                )

    def record_alert_and_stats(self, alert: Dict[str, Any], stats: Dict[str, Any], max_alerts: int = 500) -> None:
        stats_rows = self._stats_rows(stats)
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, timestamp, client_ip, attack_type, rule_id, rule_name,
                        severity, description, blocked, evidence_json, geo_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(alert.get("id", "")),
                        str(alert.get("timestamp", "")),
                        str(alert.get("client_ip", "")),
                        str(alert.get("attack_type", "")),
                        str(alert.get("rule_id", "")),
                        str(alert.get("rule_name", "")),
                        str(alert.get("severity", "")),
                        str(alert.get("description", "")),
                        1 if alert.get("blocked") else 0,
                        json.dumps(alert.get("evidence") or {}),
                        json.dumps(alert.get("geo") or {}),
                    ),
                )
                self._conn.execute(
                    "DELETE FROM alerts WHERE seq NOT IN (SELECT seq FROM alerts ORDER BY seq DESC LIMIT ?)",
                    (max(1, int(max_alerts)),),
                )
                self._conn.executemany(
                    "INSERT INTO stats_counters (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    stats_rows,
                )

    def load_alerts(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                """
                SELECT alert_id, timestamp, client_ip, attack_type, rule_id, rule_name,
                       severity, description, blocked, evidence_json, geo_json
                FROM alerts
                ORDER BY seq DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        alerts: List[Dict[str, Any]] = []
        for row in rows:
            alerts.append(
                {
                    "id": row["alert_id"],
                    "timestamp": row["timestamp"],
                    "client_ip": row["client_ip"],
                    "attack_type": row["attack_type"],
                    "rule_id": row["rule_id"],
                    "rule_name": row["rule_name"],
                    "severity": row["severity"],
                    "description": row["description"],
                    "evidence": json.loads(row["evidence_json"]),
                    "geo": json.loads(row["geo_json"]),
                    "blocked": bool(row["blocked"]),
                }
            )
        return alerts

    def upsert_active_block(self, entry_record: Dict[str, Any], history_entry: Dict[str, Any]) -> None:
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO active_blocks (
                        ip, attack_type, severity, rule_id, reason,
                        evidence_json, duration_seconds, blocked_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        attack_type = excluded.attack_type,
                        severity = excluded.severity,
                        rule_id = excluded.rule_id,
                        reason = excluded.reason,
                        evidence_json = excluded.evidence_json,
                        duration_seconds = excluded.duration_seconds,
                        blocked_at = excluded.blocked_at,
                        expires_at = excluded.expires_at
                    """,
                    (
                        entry_record["ip"],
                        entry_record["attack_type"],
                        entry_record["severity"],
                        entry_record["rule_id"],
                        entry_record["reason"],
                        json.dumps(entry_record.get("evidence") or {}),
                        int(entry_record["duration_seconds"]),
                        float(entry_record["blocked_at"]),
                        entry_record["expires_at"],
                    ),
                )
                self._conn.execute(
                    "INSERT INTO block_history (ip, action, reason, recorded_at, entry_json) VALUES (?, 'BLOCK', ?, ?, ?)",
                    (
                        entry_record["ip"],
                        entry_record["reason"],
                        float(entry_record["blocked_at"]),
                        json.dumps(history_entry),
                    ),
                )

    def delete_active_block(self, ip: str, unblock_reason: str) -> None:
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute("DELETE FROM active_blocks WHERE ip = ?", (ip,))
                self._conn.execute(
                    "INSERT INTO block_history (ip, action, reason, recorded_at, entry_json) VALUES (?, 'UNBLOCK', ?, ?, ?)",
                    (ip, unblock_reason, time.time(), json.dumps({"ip": ip, "reason": unblock_reason})),
                )

    def load_active_blocks(self) -> List[Dict[str, Any]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                """
                SELECT ip, attack_type, severity, rule_id, reason,
                       evidence_json, duration_seconds, blocked_at, expires_at
                FROM active_blocks
                """
            ).fetchall()
        return [
            {
                "ip": row["ip"],
                "attack_type": row["attack_type"],
                "severity": row["severity"],
                "rule_id": row["rule_id"],
                "reason": row["reason"],
                "evidence": json.loads(row["evidence_json"]),
                "duration_seconds": int(row["duration_seconds"]),
                "blocked_at": float(row["blocked_at"]),
                "expires_at": float(row["expires_at"]) if row["expires_at"] is not None else None,
            }
            for row in rows
        ]

    def load_block_history(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT entry_json FROM block_history WHERE action = 'BLOCK' ORDER BY id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [json.loads(row["entry_json"]) for row in reversed(rows)]

    def ping(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            try:
                self._conn.execute("SELECT 1").fetchone()
                return True
            except sqlite3.Error:
                return False

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True
