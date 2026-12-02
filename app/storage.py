from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any


class SIEMStore:
    """SQLite WAL store for ingested cloud logs, correlated alerts, triage status, and audit logs."""

    def __init__(self, data_dir: str) -> None:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self.db_path = os.path.join(data_dir, "siem_logs.db")
        self._lock = Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA foreign_keys=ON;
                PRAGMA busy_timeout=5000;

                CREATE TABLE IF NOT EXISTS log_entries (
                    id TEXT PRIMARY KEY,
                    service TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    ingested_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_logs_ingested ON log_entries(ingested_at DESC);

                CREATE TABLE IF NOT EXISTS siem_alerts (
                    id TEXT PRIMARY KEY,
                    log_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    service TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    raw_log TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (log_id) REFERENCES log_entries(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_created ON siem_alerts(created_at DESC);

                CREATE TABLE IF NOT EXISTS siem_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def ping(self) -> None:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    def save_log_and_alerts(self, log_entry: dict[str, Any], alerts: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        log_id = "log-" + secrets.token_hex(6)
        now = datetime.now(timezone.utc).isoformat()
        saved_alerts: list[dict[str, Any]] = []

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO log_entries (id, service, source_ip, level, message, metadata_json, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    log_entry["service"],
                    log_entry["source_ip"],
                    log_entry["level"],
                    log_entry["message"],
                    json.dumps(log_entry.get("metadata", {})),
                    now,
                ),
            )
            for al in alerts:
                aid = "alr-" + secrets.token_hex(6)
                self._conn.execute(
                    """
                    INSERT INTO siem_alerts (id, log_id, rule_id, severity, source_ip, service, reason, status, raw_log, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                    """,
                    (
                        aid,
                        log_id,
                        al["rule_id"],
                        al["severity"],
                        log_entry["source_ip"],
                        log_entry["service"],
                        al["reason"],
                        log_entry["message"],
                        now,
                    ),
                )
                saved_alerts.append({**al, "id": aid, "log_id": log_id, "source_ip": log_entry["source_ip"], "service": log_entry["service"], "status": "OPEN", "created_at": now})
            self._conn.commit()

        return {**log_entry, "id": log_id, "ingested_at": now}, saved_alerts

    def acknowledge_alert(self, alert_id: str, new_status: str) -> dict[str, Any] | None:
        with self._lock:
            info = self._conn.execute("UPDATE siem_alerts SET status = ? WHERE id = ?", (new_status, alert_id))
            self._conn.commit()
            if info.changes == 0 if hasattr(info, "changes") else info.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM siem_alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(row) if row else None

    def list_alerts(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM siem_alerts ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._lock:
            total_logs = self._conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]
            total_alerts = self._conn.execute("SELECT COUNT(*) FROM siem_alerts").fetchone()[0]
            open_alerts = self._conn.execute("SELECT COUNT(*) FROM siem_alerts WHERE status = 'OPEN'").fetchone()[0]
            return {"total_logs": int(total_logs), "total_alerts": int(total_alerts), "open_alerts": int(open_alerts)}

    def record_event(self, actor: str, action: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO siem_audit_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
                (actor, action, detail, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
