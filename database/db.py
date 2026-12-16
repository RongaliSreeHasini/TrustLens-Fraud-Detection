"""SQLite persistence layer for TRUSTLENS analysis history and contact messages."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _connect(db_path: str | Path) -> sqlite3.Connection:
    """Create a SQLite connection with row dictionary access."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str | Path) -> None:
    """Initialize required SQLite tables and indexes if they do not exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                domain TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                classification TEXT NOT NULL CHECK (classification IN ('GREEN', 'YELLOW', 'RED')),
                classification_label TEXT NOT NULL,
                summary TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_analysis_history_created_at
            ON analysis_history (created_at DESC);
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                subject TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_analysis(db_path: str | Path, analysis_result: dict[str, Any]) -> int:
    """Persist a completed URL analysis result and return its row ID."""
    created_at = analysis_result.get("analyzed_at") or _utc_now_iso()
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analysis_history (
                url,
                normalized_url,
                domain,
                risk_score,
                classification,
                classification_label,
                summary,
                result_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                analysis_result["submitted_url"],
                analysis_result["normalized_url"],
                analysis_result["domain"],
                int(analysis_result["risk_score"]),
                analysis_result["classification"],
                analysis_result["classification_label"],
                analysis_result["explanation"]["summary"],
                json.dumps(analysis_result),
                created_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_history(db_path: str | Path, limit: int = 50) -> list[dict[str, Any]]:
    """Retrieve recent URL analysis records ordered newest first."""
    safe_limit = max(1, min(int(limit), 200))
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                id,
                url,
                normalized_url,
                domain,
                risk_score,
                classification,
                classification_label,
                summary,
                created_at
            FROM analysis_history
            ORDER BY id DESC
            LIMIT ?;
            """,
            (safe_limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis_by_id(db_path: str | Path, entry_id: int) -> dict[str, Any] | None:
    """Retrieve a single stored analysis including its full parsed JSON payload."""
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, result_json, created_at
            FROM analysis_history
            WHERE id = ?;
            """,
            (int(entry_id),),
        ).fetchone()
    if row is None:
        return None
    payload = json.loads(row["result_json"])
    payload["history_id"] = row["id"]
    payload["analyzed_at"] = row["created_at"]
    return payload


def delete_history_entry(db_path: str | Path, entry_id: int) -> bool:
    """Delete an analysis history entry by ID. Returns True if a row was deleted."""
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM analysis_history WHERE id = ?;",
            (int(entry_id),),
        )
        conn.commit()
        return cursor.rowcount > 0


def clear_history(db_path: str | Path) -> int:
    """Remove all analysis history records and return the number deleted."""
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM analysis_history;")
        conn.commit()
        return int(cursor.rowcount)


def save_contact_message(
    db_path: str | Path,
    *,
    name: str,
    email: str,
    subject: str,
    category: str,
    message: str,
) -> int:
    """Persist a contact form submission and return its row ID."""
    created_at = _utc_now_iso()
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO contact_messages (name, email, subject, category, message, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (name, email, subject, category, message, created_at),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_contact_messages(db_path: str | Path, limit: int = 50) -> list[dict[str, Any]]:
    """Retrieve stored contact messages ordered newest first."""
    safe_limit = max(1, min(int(limit), 200))
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, name, email, subject, category, message, created_at
            FROM contact_messages
            ORDER BY id DESC
            LIMIT ?;
            """,
            (safe_limit,),
        ).fetchall()
    return [dict(row) for row in rows]
