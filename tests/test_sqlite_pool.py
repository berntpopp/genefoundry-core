"""Tests for genefoundry_core.sqlite_pool."""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from genefoundry_core import sqlite_pool as pool_mod
from genefoundry_core.sqlite_pool import ReadOnlySqlitePool, SqlitePoolError


def _make_db(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
    conn.executemany("INSERT INTO items VALUES (?, ?)", [(i, f"item-{i}") for i in range(50)])
    conn.commit()
    conn.close()
    return path


class _CustomPoolError(RuntimeError):
    pass


def test_reexports_sqlite3() -> None:
    assert pool_mod.sqlite3 is sqlite3


def test_read_only_pragmas_and_write_rejection(tmp_path: Path) -> None:
    db = _make_db(tmp_path / "test.sqlite")
    with ReadOnlySqlitePool(db, maxsize=2) as pool:
        row = pool.fetchone("SELECT label FROM items WHERE id = ?", (7,))
        assert row is not None
        assert row["label"] == "item-7"

        rows = pool.fetchall("SELECT id FROM items WHERE id < ? ORDER BY id", (5,))
        assert [r["id"] for r in rows] == [0, 1, 2, 3, 4]

        with pool.connection() as conn:
            assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
            assert conn.execute("PRAGMA temp_store").fetchone()[0] == 2
            with pytest.raises(sqlite3.OperationalError):
                conn.execute("INSERT INTO items VALUES (999, 'nope')")


def test_percent_encoded_special_characters_and_immutable_mode(tmp_path: Path) -> None:
    db = _make_db(tmp_path / "dir #1?%20" / "db #name?.sqlite")
    with ReadOnlySqlitePool(db, maxsize=2, immutable=True) as pool:
        row = pool.fetchone("SELECT COUNT(*) AS n FROM items")
        assert row is not None
        assert row["n"] == 50


def test_concurrent_reads_respect_maxsize_bound(tmp_path: Path) -> None:
    db = _make_db(tmp_path / "concurrent.sqlite")
    with ReadOnlySqlitePool(db, maxsize=3) as pool:

        def worker(idx: int) -> str:
            row = pool.fetchone("SELECT label FROM items WHERE id = ?", (idx % 50,))
            assert row is not None
            return str(row["label"])

        with ThreadPoolExecutor(max_workers=10) as ex:
            results = list(ex.map(worker, range(60)))

        assert len(results) == 60
        assert results[12] == "item-12"
        assert pool._created <= 3


def test_close_drains_inflight_and_blocks_new_queries(tmp_path: Path) -> None:
    db = _make_db(tmp_path / "close.sqlite")
    pool = ReadOnlySqlitePool(
        db,
        maxsize=1,
        error_cls=_CustomPoolError,
        closed_error_message="custom closed",
    )
    entered = threading.Event()
    release = threading.Event()
    waiter_error: list[Exception] = []

    def holder() -> None:
        with pool.connection() as conn:
            entered.set()
            release.wait(timeout=2.0)
            assert conn.execute("SELECT 1").fetchone()[0] == 1

    def waiter() -> None:
        entered.wait(timeout=2.0)
        try:
            pool.fetchone("SELECT 1")
        except Exception as exc:
            waiter_error.append(exc)

    t1 = threading.Thread(target=holder)
    t2 = threading.Thread(target=waiter)
    t1.start()
    t2.start()
    assert entered.wait(timeout=2.0)

    pool.close()
    release.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)

    assert len(waiter_error) == 1
    assert isinstance(waiter_error[0], _CustomPoolError)
    assert str(waiter_error[0]) == "custom closed"

    with pytest.raises(_CustomPoolError, match="custom closed"):
        pool.fetchall("SELECT 1")
    with pytest.raises(_CustomPoolError, match="custom closed"):
        pool.compat_connection()


def test_compat_connection_is_lazy_and_closed(tmp_path: Path) -> None:
    db = _make_db(tmp_path / "compat.sqlite")
    pool = ReadOnlySqlitePool(db)
    c1 = pool.compat_connection()
    c2 = pool.compat_connection()
    assert c1 is c2
    assert c1.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 50
    pool.close()
    with pytest.raises(sqlite3.ProgrammingError):
        c1.execute("SELECT 1")


def test_pragma_failure_closes_connection_without_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _make_db(tmp_path / "pragma_fail.sqlite")
    closed = False

    class _FailingConn:
        row_factory: object = None

        def execute(self, _sql: str) -> None:
            raise sqlite3.OperationalError("pragma failed")

        def close(self) -> None:
            nonlocal closed
            closed = True

    monkeypatch.setattr(pool_mod.sqlite3, "connect", lambda *_a, **_kw: _FailingConn())
    with pytest.raises(_CustomPoolError, match="cannot open"):
        ReadOnlySqlitePool(db, error_cls=_CustomPoolError, open_error_message="cannot open")
    assert closed is True


def test_missing_database_raises_pool_error(tmp_path: Path) -> None:
    with pytest.raises(SqlitePoolError):
        ReadOnlySqlitePool(tmp_path / "does-not-exist.sqlite")


def test_mmap_size_pragma_and_finalize_readonly_db(tmp_path: Path) -> None:
    db = tmp_path / "opt.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
    conn.execute("CREATE INDEX idx_items_label ON items(label)")
    conn.executemany("INSERT INTO items VALUES (?, ?)", [(i, f"item-{i}") for i in range(50)])
    pool_mod.finalize_readonly_db(conn)
    conn.commit()
    stat = conn.execute("SELECT COUNT(*) FROM sqlite_stat1").fetchone()[0]
    conn.close()
    assert stat >= 1

    with ReadOnlySqlitePool(db, maxsize=2, mmap_size_bytes=67_108_864) as pool:
        with pool.connection() as ro:
            mmap = ro.execute("PRAGMA mmap_size").fetchone()[0]
            assert mmap >= 0  # some builds clamp or cap mmap_size; must execute cleanly
        row = pool.fetchone("SELECT label FROM items WHERE id = ?", (12,))
        assert row is not None and row["label"] == "item-12"
