"""Taint shared between Airlock processes that serve the same MCP client.

A client starts one ``airlock wrap`` per stdio server, so each process sees only
its own server's results. Without sharing, a value read through one server
(a file, a web page) and sent through another (email, chat) is not caught.

Each process publishes the values it taints to ``data_dir/taint.db`` and, before
scanning a call, imports what the other processes of the same client have
published since its last look. The scope is the client name the proxy learns
from ``initialize`` (``""`` until then), so two different clients do not see
each other's data.

The file holds tainted values, which can include secrets read by a
``source_secret`` tool. It is created readable by the owner only, rows expire
with ``taint.ttl_seconds`` and are deleted on the next write after that, and
``taint.shared: false`` turns sharing off.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Final

from airlock.taint.table import TaintEntry, TaintTable

# Imported entries carry this call index; reasons say "through another process".
SHARED_CALL_INDEX: Final = -1
_STATE_CURSOR = "taint.shared_cursor"
_BUSY_TIMEOUT_MS: Final = 2000
_IMPORT_BATCH: Final = 5000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS taint (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    instance TEXT NOT NULL,
    family TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT NOT NULL,
    source_server TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    added REAL NOT NULL,
    UNIQUE (scope, instance, family, key)
);
CREATE INDEX IF NOT EXISTS taint_scope_id ON taint (scope, id);
CREATE INDEX IF NOT EXISTS taint_added ON taint (added);
"""


class SharedTaint:
    """Publish and import tainted values through a per-user SQLite file."""

    def __init__(
        self,
        path: Path,
        *,
        ttl_seconds: float = 3600.0,
        max_rows: int = 40_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = path
        self.ttl_seconds = ttl_seconds
        self.max_rows = max_rows
        self.instance = uuid.uuid4().hex
        self.scope = ""
        self._clock = clock
        self._conn: sqlite3.Connection | None = None
        self._failed = False

    # ------------------------------------------------------------------ plumbing

    def _connect(self) -> sqlite3.Connection | None:
        if self._conn is not None or self._failed:
            return self._conn
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
            conn = sqlite3.connect(self.path, timeout=_BUSY_TIMEOUT_MS / 1000)
            conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA)
            conn.commit()
        except (OSError, sqlite3.Error) as exc:
            self._disable(exc)
            return None
        self._conn = conn
        return conn

    def _disable(self, exc: Exception) -> None:
        # Sharing is an extra: on failure the process keeps its own taint table.
        self._failed = True
        sys.stderr.write(
            f"airlock: shared taint disabled ({type(exc).__name__}: {exc}); "
            "taint is tracked per process\n"
        )

    def _cutoff(self) -> float | None:
        return self._clock() - self.ttl_seconds if self.ttl_seconds > 0 else None

    # --------------------------------------------------------------------- write

    def publish(self, entries: Iterable[TaintEntry]) -> int:
        """Record entries for the other processes; returns how many were written."""
        rows = [
            (
                self.scope,
                self.instance,
                entry.family,
                entry.key,
                entry.kind,
                entry.value,
                entry.label,
                entry.source_server,
                entry.source_tool,
                self._clock(),
            )
            for entry in entries
            if entry.call_index != SHARED_CALL_INDEX  # never re-publish imports
        ]
        if not rows:
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        try:
            # REPLACE gives a refreshed row a new id, so other processes see a
            # later sighting (and an untrusted value turning secret) again.
            conn.executemany(
                "INSERT OR REPLACE INTO taint (scope, instance, family, key, kind, value,"
                " label, source_server, source_tool, added)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            cutoff = self._cutoff()
            if cutoff is not None:
                conn.execute("DELETE FROM taint WHERE added < ?", (cutoff,))
            conn.execute(
                "DELETE FROM taint WHERE id <= (SELECT MAX(id) FROM taint) - ?",
                (self.max_rows,),
            )
            conn.commit()
        except sqlite3.Error as exc:
            self._disable(exc)
            return 0
        return len(rows)

    # ---------------------------------------------------------------------- read

    def pull(self, table: TaintTable, state: dict[str, object]) -> int:
        """Import rows other processes published since this session last looked."""
        conn = self._connect()
        if conn is None:
            return 0
        cursor = state.get(_STATE_CURSOR)
        last = cursor if isinstance(cursor, int) else 0
        cutoff = self._cutoff()
        try:
            rows = conn.execute(
                "SELECT id, family, key, kind, value, label, source_server, source_tool"
                " FROM taint WHERE scope = ? AND id > ? AND instance != ? AND added >= ?"
                " ORDER BY id LIMIT ?",
                (self.scope, last, self.instance, cutoff or 0.0, _IMPORT_BATCH),
            ).fetchall()
        except sqlite3.Error as exc:
            self._disable(exc)
            return 0
        if not rows:
            return 0
        for _row_id, family, key, kind, value, label, server, tool in rows:
            table.add(
                key=key,
                family=family,
                kind=kind,
                value=value,
                label="secret" if label == "secret" else "untrusted",
                source_server=server,
                source_tool=tool,
                call_index=SHARED_CALL_INDEX,
                snippet="",
            )
        table.commit()
        state[_STATE_CURSOR] = int(rows[-1][0])
        return len(rows)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


def shared_taint_path(data_dir: Path) -> Path:
    return data_dir / "taint.db"


__all__ = ["SHARED_CALL_INDEX", "SharedTaint", "shared_taint_path"]
