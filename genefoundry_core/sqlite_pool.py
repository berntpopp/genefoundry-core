"""Bounded read-only SQLite connection pool (stdlib only).

Re-exports ``sqlite3`` so downstream shims and tests that monkeypatch
``pool_mod.sqlite3.connect`` continue to work transparently.
"""

from __future__ import annotations

import queue
import sqlite3
import threading
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Self

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path
    from types import TracebackType

DEFAULT_POOL_SIZE = 4
DEFAULT_MMAP_SIZE_BYTES = 67_108_864
CLOSE_WAIT_S = 0.05

__all__ = [
    "CLOSE_WAIT_S",
    "DEFAULT_MMAP_SIZE_BYTES",
    "DEFAULT_POOL_SIZE",
    "ReadOnlySqlitePool",
    "SqlitePoolError",
    "finalize_readonly_db",
    "sqlite3",
]


def finalize_readonly_db(conn: sqlite3.Connection) -> None:
    """Run build-time query-planner statistics and optimization before sealing a read-only DB."""
    conn.execute("ANALYZE")
    conn.execute("PRAGMA optimize")


class SqlitePoolError(RuntimeError):
    """Default error raised when a read-only SQLite pool cannot open or is closed."""


class ReadOnlySqlitePool:
    """Small bounded pool of read-only SQLite connections.

    Lazily opens connections up to ``maxsize``, percent-encodes ``db_path`` via
    ``Path.as_uri()``, applies read-only/memory PRAGMAs inside a guarded
    ``try/except`` that closes leaked connections on failure, and closes every
    checked-out connection once :meth:`close` is called.
    """

    def __init__(
        self,
        db_path: Path,
        *,
        maxsize: int = DEFAULT_POOL_SIZE,
        immutable: bool = False,
        cache_size_kb: int = 2000,
        mmap_size_bytes: int = 0,
        error_cls: type[Exception] = SqlitePoolError,
        open_error_message: str = "The local SQLite database could not be opened.",
        closed_error_message: str = "The SQLite connection pool is closed.",
    ) -> None:
        query = "?mode=ro&immutable=1" if immutable else "?mode=ro"
        self._uri = db_path.resolve().as_uri() + query
        self._maxsize = max(1, maxsize)
        self._cache_size = -abs(cache_size_kb)
        self._mmap_size = max(0, int(mmap_size_bytes))
        self._error_cls = error_cls
        self._open_error_message = open_error_message
        self._closed_error_message = closed_error_message
        self._pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=self._maxsize)
        self._lock = threading.Lock()
        self._created = 0
        self._closed = False
        self._compat_conn: sqlite3.Connection | None = None
        first = self._open_connection()
        self._created = 1
        self._pool.put_nowait(first)

    def _open_connection(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(self._uri, uri=True, check_same_thread=False)
        except sqlite3.Error as exc:
            raise self._error_cls(self._open_error_message) from exc
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA temp_store = MEMORY")
            conn.execute(f"PRAGMA cache_size = {self._cache_size}")
            if self._mmap_size > 0:
                conn.execute(f"PRAGMA mmap_size = {self._mmap_size}")
        except sqlite3.Error as exc:
            conn.close()
            raise self._error_cls(self._open_error_message) from exc
        return conn

    def _is_closed(self) -> bool:
        return self._closed

    def _acquire(self) -> sqlite3.Connection:
        create = False
        with self._lock:
            if self._is_closed():
                raise self._error_cls(self._closed_error_message)
            try:
                return self._pool.get_nowait()
            except queue.Empty:
                if self._created < self._maxsize:
                    self._created += 1
                    create = True
        if create:
            try:
                conn = self._open_connection()
            except BaseException:
                with self._lock:
                    self._created -= 1
                raise
            with self._lock:
                if self._is_closed():
                    conn.close()
                    raise self._error_cls(self._closed_error_message)
            return conn
        while True:
            try:
                conn = self._pool.get(timeout=CLOSE_WAIT_S)
                break
            except queue.Empty:
                with self._lock:
                    if self._is_closed():
                        raise self._error_cls(self._closed_error_message) from None
        with self._lock:
            if self._is_closed():
                conn.close()
                raise self._error_cls(self._closed_error_message)
        return conn

    def _release(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            if self._is_closed():
                conn.close()
                return
            try:
                self._pool.put_nowait(conn)
            except queue.Full:
                conn.close()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Check out a pooled read-only connection and return it on exit."""
        conn = self._acquire()
        try:
            yield conn
        finally:
            self._release(conn)

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        """Execute a read query on a pooled connection and return one row."""
        with self.connection() as conn:
            row: sqlite3.Row | None = conn.execute(sql, params).fetchone()
            return row

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Execute a read query on a pooled connection and return all rows."""
        with self.connection() as conn:
            rows: list[sqlite3.Row] = conn.execute(sql, params).fetchall()
            return rows

    def compat_connection(self) -> sqlite3.Connection:
        """Lazily open a dedicated read-only connection for legacy ``_conn`` callers."""
        with self._lock:
            if self._is_closed():
                raise self._error_cls(self._closed_error_message)
            if self._compat_conn is None:
                self._compat_conn = self._open_connection()
            return self._compat_conn

    def close(self) -> None:
        """Mark the pool closed and close all idle and compat connections."""
        with self._lock:
            self._closed = True
            conns: list[sqlite3.Connection] = []
            while True:
                try:
                    conns.append(self._pool.get_nowait())
                except queue.Empty:
                    break
            if self._compat_conn is not None:
                conns.append(self._compat_conn)
                self._compat_conn = None
        for conn in conns:
            conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
