"""SQLite user, session, and scan-history store (stored strictly under ``runtime/``).

The evidence store is NEVER placed in SQLite (WEB_HANDOVER.md). This module
handles safe non-destructive schema migrations, user accounts, hashed sessions,
and user-scoped scan history backed by ``PipelineReport`` JSON artifacts.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from .auth import ConflictError, hash_session_token


_SCANS_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    user_id TEXT,
    project_id TEXT NOT NULL,
    project_name TEXT NOT NULL,
    input_kind TEXT NOT NULL,
    input_summary TEXT NOT NULL,
    variant TEXT NOT NULL,
    registry_mode TEXT NOT NULL,
    evidence_cutoff TEXT,
    verifier_enabled INTEGER NOT NULL,
    status TEXT NOT NULL,
    current_stage TEXT,
    stages_json TEXT NOT NULL,
    summary_json TEXT,
    metrics_json TEXT,
    failures_json TEXT NOT NULL,
    error_message TEXT,
    run_dir TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
"""

_USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    organization TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'Security Engineer',
    theme_preference TEXT NOT NULL DEFAULT 'dark',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

_SESSIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    remember_me INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users (user_id)
);
"""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _user_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "organization": row["organization"] or "",
        "role": row["role"] or "Security Engineer",
        "theme_preference": row["theme_preference"] if row["theme_preference"] in ("dark", "light") else "dark",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


class ScanStore:
    """Thread-safe SQLite store for users, sessions, and user-scoped scan records."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._migrate()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _migrate(self) -> None:
        """Apply non-destructive migrations, preserving any pre-existing scan rows."""
        with self._lock, self._connect() as conn:
            conn.execute(_SCANS_SCHEMA)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
            if "user_id" not in cols:
                conn.execute("ALTER TABLE scans ADD COLUMN user_id TEXT")
            conn.execute(_USERS_SCHEMA)
            conn.execute(_SESSIONS_SCHEMA)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash)")
            conn.commit()

    # ------------------------------------------------------------------ users & sessions

    def create_user(
        self,
        *,
        full_name: str,
        email: str,
        password_hash: str,
        organization: str = "",
        role: str = "Security Engineer",
        theme_preference: str = "dark",
    ) -> tuple[dict[str, Any], int]:
        now = _utc_now().isoformat()
        user_id = f"usr-{uuid.uuid4().hex[:16]}"
        theme = theme_preference if theme_preference in ("dark", "light") else "dark"
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone()
            if existing is not None:
                raise ConflictError("An account with this email address already exists.")
            user_count = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
            try:
                conn.execute(
                    """
                    INSERT INTO users (
                        user_id, full_name, email, password_hash, organization, role,
                        theme_preference, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, full_name, email, password_hash, organization, role, theme, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError("An account with this email address already exists.") from exc

            adopted_legacy = 0
            if user_count == 0:
                cur = conn.execute("UPDATE scans SET user_id = ? WHERE user_id IS NULL", (user_id,))
                adopted_legacy = cur.rowcount or 0
            conn.commit()
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        assert row is not None
        return _user_dict(row), adopted_legacy

    def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if row is None:
            return None
        d = _user_dict(row)
        d["password_hash"] = row["password_hash"]
        return d

    def get_user_by_id(self, user_id: str) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return _user_dict(row) if row is not None else None

    def get_user_password_hash(self, user_id: str) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return row["password_hash"] if row is not None else None

    def update_user_profile(
        self,
        user_id: str,
        *,
        full_name: Optional[str] = None,
        organization: Optional[str] = None,
        role: Optional[str] = None,
        theme_preference: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        fields: list[str] = []
        values: list[Any] = []
        if full_name is not None:
            fields.append("full_name = ?")
            values.append(full_name)
        if organization is not None:
            fields.append("organization = ?")
            values.append(organization)
        if role is not None:
            fields.append("role = ?")
            values.append(role)
        if theme_preference in ("dark", "light"):
            fields.append("theme_preference = ?")
            values.append(theme_preference)
        if fields:
            fields.append("updated_at = ?")
            values.append(_utc_now().isoformat())
            values.append(user_id)
            with self._lock, self._connect() as conn:
                conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE user_id = ?", values)
                conn.commit()
        return self.get_user_by_id(user_id)

    def update_user_password(self, user_id: str, new_password_hash: str) -> None:
        now = _utc_now().isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
                (new_password_hash, now, user_id),
            )
            conn.commit()

    def create_session(self, user_id: str, raw_token: str, *, ttl_seconds: int, remember_me: bool) -> dict[str, Any]:
        now = _utc_now()
        expires = now + timedelta(seconds=ttl_seconds)
        session_id = f"ses-{uuid.uuid4().hex[:16]}"
        token_hash = hash_session_token(raw_token)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, user_id, token_hash, remember_me, expires_at, created_at, last_seen_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    session_id,
                    user_id,
                    token_hash,
                    1 if remember_me else 0,
                    expires.isoformat(),
                    now.isoformat(),
                    now.isoformat(),
                ),
            )
            conn.commit()
        return {"session_id": session_id, "expires_at": expires.isoformat(), "remember_me": remember_me}

    def authenticate_session(self, raw_token: str) -> Optional[dict[str, Any]]:
        if not raw_token:
            return None
        token_hash = hash_session_token(raw_token)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.session_id, s.expires_at, s.revoked_at, u.*
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                return None
            try:
                exp = datetime.fromisoformat(row["expires_at"])
            except ValueError:
                return None
            if exp <= now:
                return None
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?",
                (now.isoformat(), row["session_id"]),
            )
            conn.commit()
        return _user_dict(row)

    def revoke_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        token_hash = hash_session_token(raw_token)
        now = _utc_now().isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, token_hash),
            )
            conn.commit()

    # ------------------------------------------------------------------ scans

    def create_scan(self, record: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, user_id, project_id, project_name, input_kind, input_summary,
                    variant, registry_mode, evidence_cutoff, verifier_enabled,
                    status, current_stage, stages_json, summary_json, metrics_json,
                    failures_json, error_message, run_dir, created_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["scan_id"],
                    record.get("user_id"),
                    record["project_id"],
                    record["project_name"],
                    record["input_kind"],
                    record["input_summary"],
                    record["variant"],
                    record["registry_mode"],
                    record.get("evidence_cutoff"),
                    1 if record.get("verifier_enabled", True) else 0,
                    record["status"],
                    record.get("current_stage"),
                    json.dumps(record["stages"]),
                    json.dumps(record["summary"]) if record.get("summary") is not None else None,
                    json.dumps(record["metrics"]) if record.get("metrics") is not None else None,
                    json.dumps(record.get("failures", [])),
                    record.get("error_message"),
                    record["run_dir"],
                    record["created_at"],
                    record.get("finished_at"),
                ),
            )
            conn.commit()

    def update_scan(
        self,
        scan_id: str,
        *,
        status: Optional[str] = None,
        current_stage: Optional[str] = None,
        stages: Optional[dict[str, str]] = None,
        summary: Optional[dict[str, Any]] = None,
        metrics: Optional[dict[str, Any]] = None,
        failures: Optional[list[dict[str, Any]]] = None,
        error_message: Optional[str] = None,
        finished_at: Optional[str] = None,
    ) -> None:
        fields: list[str] = []
        values: list[Any] = []
        if status is not None:
            fields.append("status = ?")
            values.append(status)
        if current_stage is not None:
            fields.append("current_stage = ?")
            values.append(current_stage)
        if stages is not None:
            fields.append("stages_json = ?")
            values.append(json.dumps(stages))
        if summary is not None:
            fields.append("summary_json = ?")
            values.append(json.dumps(summary))
        if metrics is not None:
            fields.append("metrics_json = ?")
            values.append(json.dumps(metrics))
        if failures is not None:
            fields.append("failures_json = ?")
            values.append(json.dumps(failures))
        if error_message is not None:
            fields.append("error_message = ?")
            values.append(error_message)
        if finished_at is not None:
            fields.append("finished_at = ?")
            values.append(finished_at)
        if not fields:
            return
        values.append(scan_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE scan_id = ?", values)
            conn.commit()

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "scan_id": row["scan_id"],
            "user_id": row["user_id"],
            "project_id": row["project_id"],
            "project_name": row["project_name"],
            "input_kind": row["input_kind"],
            "input_summary": row["input_summary"],
            "variant": row["variant"],
            "registry_mode": row["registry_mode"],
            "evidence_cutoff": row["evidence_cutoff"],
            "verifier_enabled": bool(row["verifier_enabled"]),
            "status": row["status"],
            "current_stage": row["current_stage"],
            "stages": json.loads(row["stages_json"]),
            "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
            "metrics": json.loads(row["metrics_json"]) if row["metrics_json"] else None,
            "failures": json.loads(row["failures_json"]),
            "error_message": row["error_message"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "_run_dir": row["run_dir"],
        }

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_scans(
        self,
        *,
        user_id: Optional[str] = None,
        limit: int = 25,
        status: Optional[str] = None,
        variant: Optional[str] = None,
        registry_mode: Optional[str] = None,
        search: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if variant and variant != "all":
            clauses.append("variant = ?")
            params.append(variant)
        if registry_mode and registry_mode != "all":
            clauses.append("registry_mode = ?")
            params.append(registry_mode)
        if search and search.strip():
            q = f"%{search.strip()}%"
            clauses.append("(scan_id LIKE ? OR project_name LIKE ? OR input_summary LIKE ?)")
            params.extend([q, q, q])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 200)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM scans {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        out = []
        for r in rows:
            item = self._row_to_dict(r)
            item.pop("_run_dir", None)
            out.append(item)
        return out

    def delete_scan(self, scan_id: str, user_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE scan_id = ? AND user_id = ?",
                (scan_id, user_id),
            )
            conn.commit()
            return (cur.rowcount or 0) > 0

    def get_report(self, scan_id: str) -> Optional[dict[str, Any]]:
        rec = self.get_scan(scan_id)
        if rec is None:
            return None
        report_path = Path(rec["_run_dir"]) / "report.json"
        if not report_path.is_file():
            return None
        try:
            return json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def dashboard_stats(self, user_id: Optional[str] = None) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT scan_id, project_name, status, variant, registry_mode, input_kind, "
                    "summary_json, metrics_json, created_at FROM scans WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT scan_id, project_name, status, variant, registry_mode, input_kind, "
                    "summary_json, metrics_json, created_at FROM scans ORDER BY created_at DESC"
                ).fetchall()

        totals: dict[str, Any] = {
            "total_scans": len(rows),
            "completed_scans": 0,
            "failed_scans": 0,
            "packages_analyzed": 0,
            "verified": 0,
            "suspicious": 0,
            "not_found": 0,
            "needs_review": 0,
            "rejected": 0,
            "latest_scan_at": rows[0]["created_at"] if rows else None,
            "latest_scan_project": rows[0]["project_name"] if rows else None,
        }
        for row in rows:
            if row["status"] == "done":
                totals["completed_scans"] += 1
            elif row["status"] == "failed":
                totals["failed_scans"] += 1
            if row["metrics_json"]:
                m = json.loads(row["metrics_json"])
                for key in ("packages_analyzed", "verified", "suspicious", "not_found", "needs_review", "rejected"):
                    totals[key] += int(m.get(key, 0))
        return totals

    def user_analytics(self, user_id: str) -> dict[str, Any]:
        """Compute genuine time-series & distribution analytics strictly from persisted scans."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT scan_id, status, variant, registry_mode, summary_json, metrics_json, created_at "
                "FROM scans WHERE user_id = ? ORDER BY created_at ASC",
                (user_id,),
            ).fetchall()

        by_day: dict[str, dict[str, int]] = {}
        finding_totals: dict[str, int] = {}
        verdict_totals: dict[str, int] = {"accept": 0, "reject": 0, "abstain": 0}
        action_totals: dict[str, int] = {}
        variant_totals: dict[str, int] = {}
        outcome_totals = {"verified": 0, "suspicious": 0, "not_found": 0, "needs_review": 0, "rejected": 0}

        for row in rows:
            day = str(row["created_at"])[:10]
            bucket = by_day.setdefault(day, {"scans": 0, "packages": 0, "suspicious": 0, "rejected": 0})
            bucket["scans"] += 1

            v = row["variant"] or "R0"
            variant_totals[v] = variant_totals.get(v, 0) + 1

            if row["metrics_json"]:
                m = json.loads(row["metrics_json"])
                bucket["packages"] += int(m.get("packages_analyzed", 0))
                bucket["suspicious"] += int(m.get("suspicious", 0))
                bucket["rejected"] += int(m.get("rejected", 0))
                for k in outcome_totals:
                    outcome_totals[k] += int(m.get(k, 0))

            if row["summary_json"]:
                s = json.loads(row["summary_json"])
                for fk, fv in (s.get("finding_counts") or {}).items():
                    finding_totals[fk] = finding_totals.get(fk, 0) + int(fv)
                for vk, vv in (s.get("verdict_counts") or {}).items():
                    verdict_totals[vk] = verdict_totals.get(vk, 0) + int(vv)
                for ak, av in (s.get("action_counts") or {}).items():
                    action_totals[ak] = action_totals.get(ak, 0) + int(av)

        activity = [{"date": day, **vals} for day, vals in sorted(by_day.items())[-14:]]
        return {
            "activity_by_day": activity,
            "finding_counts": dict(sorted(finding_totals.items(), key=lambda x: (-x[1], x[0]))),
            "verdict_counts": verdict_totals,
            "action_counts": dict(sorted(action_totals.items(), key=lambda x: (-x[1], x[0]))),
            "variant_counts": variant_totals,
            "outcome_counts": outcome_totals,
        }
