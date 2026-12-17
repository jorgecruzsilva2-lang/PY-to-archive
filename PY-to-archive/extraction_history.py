"""Private, local history of extraction and inspection jobs.

History is stored in a SQLite database under the current user's application
data directory. The module makes no network requests, stores no source contents,
and opens a short-lived connection per operation so worker threads stay isolated.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional


SCHEMA_VERSION = 1
DEFAULT_HISTORY_LIMIT = 500
MAX_JSON_BYTES = 2 * 1024 * 1024


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


def _json_safe(value: Any, *, max_bytes: int = MAX_JSON_BYTES) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        encoded = json.dumps({"note": "metadata was not JSON serializable"})
    if len(encoded.encode("utf-8", errors="replace")) > max_bytes:
        return json.dumps({"note": "metadata omitted because it exceeded the history size limit"})
    return encoded


def default_history_path() -> Path:
    if os.environ.get("APPDATA"):
        root = Path(os.environ["APPDATA"])
    elif os.environ.get("XDG_STATE_HOME"):
        root = Path(os.environ["XDG_STATE_HOME"])
    elif os.environ.get("LOCALAPPDATA"):
        root = Path(os.environ["LOCALAPPDATA"])
    else:
        root = Path.home() / ".local" / "state"
    return root / "Utility Hub" / "Py Source Finder" / "history.sqlite3"


class HistoryStore:
    """Transactional job history with bounded retention and JSON metadata."""

    def __init__(self, path: Optional[str | os.PathLike[str]] = None,
                 retention_limit: int = DEFAULT_HISTORY_LIMIT):
        self.path = Path(path).expanduser().resolve() if path else default_history_path()
        self.retention_limit = max(10, int(retention_limit))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=15, isolation_level="DEFERRED")
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS history_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    duration_seconds REAL,
                    action TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    output_path TEXT,
                    status TEXT NOT NULL,
                    source_count INTEGER NOT NULL DEFAULT 0,
                    artifact_count INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    tool_summary TEXT NOT NULL DEFAULT '{}',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_started_at ON jobs(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
            """)
            connection.execute(
                "INSERT INTO history_meta(key, value) VALUES('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )

    def start(self, action: str, target_path: str | os.PathLike[str],
              *, tools: Optional[dict[str, Any]] = None,
              metadata: Optional[dict[str, Any]] = None,
              started_at: Optional[str] = None) -> str:
        """Create a running job and return its stable UUID."""
        job_id = uuid.uuid4().hex
        target = str(Path(target_path).expanduser().resolve())
        now = started_at or _utc_now()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO jobs(job_id, started_at, action, target_path, status, tool_summary, metadata) "
                "VALUES(?, ?, ?, ?, 'running', ?, ?)",
                (job_id, now, str(action)[:80], target,
                 _json_safe(tools or {}), _json_safe(metadata or {})),
            )
            self._prune(connection)
        return job_id

    def finish(self, job_id: str, *, status: str = "completed",
               output_path: Optional[str | os.PathLike[str]] = None,
               source_count: int = 0, artifact_count: int = 0,
               failure_count: int = 0, tools: Optional[dict[str, Any]] = None,
               metadata: Optional[dict[str, Any]] = None,
               error: Optional[str] = None, finished_at: Optional[str] = None) -> bool:
        """Complete a job; returns False when no matching active record exists."""
        terminal_status = str(status).strip().lower()
        if terminal_status not in {"completed", "partial", "failed", "cancelled"}:
            raise ValueError("status deve ser completed, partial, failed ou cancelled.")
        now = finished_at or _utc_now()
        resolved_output = str(Path(output_path).expanduser().resolve()) if output_path else None
        safe_error = str(error)[:12_000] if error else None
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE jobs SET finished_at=?, duration_seconds=max(0, "
                "(julianday(?) - julianday(started_at)) * 86400), output_path=?, status=?, "
                "source_count=?, artifact_count=?, failure_count=?, "
                "tool_summary=COALESCE(?, tool_summary), "
                "metadata=CASE WHEN ? IS NULL THEN metadata ELSE ? END, error=? "
                "WHERE job_id=? AND status='running'",
                (now, now, resolved_output, terminal_status, max(0, int(source_count)),
                 max(0, int(artifact_count)), max(0, int(failure_count)),
                 _json_safe(tools) if tools is not None else None,
                 _json_safe(metadata) if metadata is not None else None,
                 _json_safe(metadata) if metadata is not None else None,
                 safe_error, job_id),
            )
            self._prune(connection)
            return cursor.rowcount > 0

    def record(self, action: str, target_path: str | os.PathLike[str], *,
               status: str = "completed", output_path: Optional[str | os.PathLike[str]] = None,
               source_count: int = 0, artifact_count: int = 0, failure_count: int = 0,
               tools: Optional[dict[str, Any]] = None, metadata: Optional[dict[str, Any]] = None,
               error: Optional[str] = None, started_at: Optional[str] = None) -> str:
        job_id = self.start(action, target_path, tools=tools, metadata=metadata, started_at=started_at)
        self.finish(job_id, status=status, output_path=output_path, source_count=source_count,
                    artifact_count=artifact_count, failure_count=failure_count,
                    tools=tools, metadata=metadata, error=error)
        return job_id

    def get(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return self._decode_row(row) if row else None

    def list(self, *, limit: int = 100, offset: int = 0,
             status: Optional[str] = None, action: Optional[str] = None,
             search: Optional[str] = None) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        offset = max(0, int(offset))
        clauses = []
        parameters: list[Any] = []
        if status:
            clauses.append("status=?")
            parameters.append(str(status).lower())
        if action:
            clauses.append("action=?")
            parameters.append(str(action))
        if search:
            clauses.append("(target_path LIKE ? OR output_path LIKE ? OR error LIKE ?)")
            value = f"%{search}%"
            parameters.extend((value, value, value))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = f"SELECT * FROM jobs{where} ORDER BY started_at DESC LIMIT ? OFFSET ?"
        parameters.extend((limit, offset))
        with self._connect() as connection:
            rows = connection.execute(sql, parameters).fetchall()
        return [self._decode_row(row) for row in rows]

    def summary(self) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS completed,
                       SUM(CASE WHEN status='partial' THEN 1 ELSE 0 END) AS partial,
                       SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed,
                       SUM(CASE WHEN status='cancelled' THEN 1 ELSE 0 END) AS cancelled,
                       SUM(source_count) AS sources,
                       SUM(artifact_count) AS artifacts,
                       SUM(failure_count) AS failures,
                       AVG(duration_seconds) AS avg_duration
                FROM jobs
            """).fetchone()
            action_rows = connection.execute(
                "SELECT action, COUNT(*) AS count FROM jobs GROUP BY action ORDER BY count DESC"
            ).fetchall()
        return {
            "total": int(row["total"] or 0),
            "completed": int(row["completed"] or 0),
            "partial": int(row["partial"] or 0),
            "failed": int(row["failed"] or 0),
            "cancelled": int(row["cancelled"] or 0),
            "sources": int(row["sources"] or 0),
            "artifacts": int(row["artifacts"] or 0),
            "failures": int(row["failures"] or 0),
            "avg_duration_seconds": round(float(row["avg_duration"] or 0), 3),
            "actions": {item["action"]: int(item["count"]) for item in action_rows},
        }

    def delete(self, job_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM jobs WHERE job_id=?", (job_id,))
            return cursor.rowcount > 0

    def clear(self, *, keep_recent: int = 0) -> int:
        keep_recent = max(0, int(keep_recent))
        with self._connect() as connection:
            if keep_recent:
                cursor = connection.execute("""
                    DELETE FROM jobs WHERE job_id NOT IN (
                        SELECT job_id FROM jobs ORDER BY started_at DESC LIMIT ?
                    )
                """, (keep_recent,))
            else:
                cursor = connection.execute("DELETE FROM jobs")
            return cursor.rowcount

    def export_json(self, *, limit: int = 1000) -> dict[str, Any]:
        return {
            "schema": "utilityhub.extraction-history.v1",
            "exported_at": _utc_now(),
            "summary": self.summary(),
            "jobs": self.list(limit=limit),
        }

    def export_csv(self, *, limit: int = 1000) -> str:
        import csv
        import io

        buffer = io.StringIO(newline="")
        columns = ("job_id", "started_at", "finished_at", "duration_seconds", "action", "target_path",
                   "output_path", "status", "source_count", "artifact_count", "failure_count", "error")
        writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for item in self.list(limit=limit):
            writer.writerow(item)
        return buffer.getvalue()

    def _prune(self, connection: sqlite3.Connection) -> None:
        connection.execute("""
            DELETE FROM jobs WHERE job_id IN (
                SELECT job_id FROM jobs ORDER BY started_at DESC LIMIT -1 OFFSET ?
            )
        """, (self.retention_limit,))

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> dict[str, Any]:
        value = dict(row)
        for name in ("tool_summary", "metadata"):
            try:
                value[name] = json.loads(value.get(name) or "{}")
            except (TypeError, json.JSONDecodeError):
                value[name] = {}
        return value


def format_job_duration(seconds: Any) -> str:
    try:
        total = max(0, int(float(seconds or 0)))
    except (TypeError, ValueError, OverflowError):
        return "—"
    minutes, remaining = divmod(total, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {remaining:02d}s"
    if minutes:
        return f"{minutes}m {remaining:02d}s"
    return f"{remaining}s"


def export_history(store: HistoryStore, destination: str | os.PathLike[str],
                   *, format: str = "json", limit: int = 1000) -> Path:
    output = Path(destination).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if format.lower() == "json":
        payload = json.dumps(store.export_json(limit=limit), ensure_ascii=False, indent=2)
    elif format.lower() == "csv":
        payload = store.export_csv(limit=limit)
    else:
        raise ValueError("Formato de exportação do histórico deve ser json ou csv.")
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(payload, encoding="utf-8", newline="")
    temporary.replace(output)
    return output
