"""Tests for genefoundry_core.runtime_data_identity (manifest-v1 and immutable-v1)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path

import pytest

from genefoundry_core.runtime_data_identity import (
    IMMUTABLE_IDENTITY_NAME,
    MANIFEST_NAME,
    ImmutableReleaseSpec,
    RuntimeDataIdentityError,
    build_identity_manifest,
    expected_immutable_identity,
    identity_digest,
    verify_immutable_identity,
    verify_runtime_identity,
    write_identity_manifest,
    write_immutable_identity,
)


def _create_sqlite(path: Path, schema_version: str = "2") -> str:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE meta (id INTEGER PRIMARY KEY, schema_version TEXT NOT NULL)")
    conn.execute("INSERT INTO meta (id, schema_version) VALUES (1, ?)", (schema_version,))
    conn.commit()
    conn.close()
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- manifest-v1 ---


def test_manifest_v1_write_and_verify_roundtrip(tmp_path: Path) -> None:
    f1 = tmp_path / "b.bin"
    sub = tmp_path / "nested"
    sub.mkdir()
    f2 = sub / "a.bin"
    f1.write_bytes(b"hello")
    f2.write_bytes(b"world")

    written = write_identity_manifest(tmp_path, "v2026.12.01", [f1, f2])
    verified = verify_runtime_identity(tmp_path)
    assert written == verified
    assert verified["release_tag"] == "v2026.12.01"
    assert verified["digest"].startswith("sha256:")
    assert len(verified["digest"]) == len("sha256:") + 64

    manifest_path = tmp_path / MANIFEST_NAME
    assert (manifest_path.stat().st_mode & 0o777) == 0o444
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [entry["path"] for entry in raw["inputs"]] == ["b.bin", "nested/a.bin"]
    assert identity_digest(raw) == verified["digest"]


def test_manifest_v1_detects_tampering_and_extra_or_missing_files(tmp_path: Path) -> None:
    f1 = tmp_path / "index.bin"
    f1.write_bytes(b"original-bytes")
    write_identity_manifest(tmp_path, "v1.0.0", [f1])

    # Same-length byte flip -> sha256 mismatch
    f1.write_bytes(b"tampered-bytes")
    with pytest.raises(RuntimeDataIdentityError, match="sha256 mismatch"):
        verify_runtime_identity(tmp_path)

    # Different size -> size_bytes mismatch
    f1.write_bytes(b"short")
    with pytest.raises(RuntimeDataIdentityError, match="size_bytes mismatch"):
        verify_runtime_identity(tmp_path)

    # Restore valid bytes, then add untracked extra file
    f1.write_bytes(b"original-bytes")
    extra = tmp_path / "rogue.bin"
    extra.write_bytes(b"rogue")
    with pytest.raises(RuntimeDataIdentityError, match="unexpected regular file"):
        verify_runtime_identity(tmp_path)
    extra.unlink()

    # Symlink in data root rejected
    link = tmp_path / "alias.bin"
    link.symlink_to(f1)
    with pytest.raises(RuntimeDataIdentityError, match="unexpected symlink"):
        verify_runtime_identity(tmp_path)
    link.unlink()

    # Missing file rejected
    f1.unlink()
    with pytest.raises(RuntimeDataIdentityError, match="missing"):
        verify_runtime_identity(tmp_path)


def test_manifest_v1_rejects_mutable_tags_and_unsorted_inputs(tmp_path: Path) -> None:
    f1 = tmp_path / "a.bin"
    f2 = tmp_path / "b.bin"
    f1.write_bytes(b"a")
    f2.write_bytes(b"b")

    for bad_tag in ("latest", "main", "HEAD", "bad tag!", ""):
        with pytest.raises(RuntimeDataIdentityError):
            build_identity_manifest(tmp_path, bad_tag, [f1])

    manifest = build_identity_manifest(tmp_path, "v1.0.0", [f1, f2])
    inputs = manifest["inputs"]
    assert isinstance(inputs, list)
    inputs.reverse()
    (tmp_path / MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(RuntimeDataIdentityError, match="lexically sorted"):
        verify_runtime_identity(tmp_path)


def test_manifest_v1_rejects_symlink_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(RuntimeDataIdentityError, match="symlink"):
        verify_runtime_identity(link)


# --- immutable-v1 ---


def test_immutable_v1_write_verify_and_cache(tmp_path: Path) -> None:
    compressed_sha = "a" * 64
    snap_dir = tmp_path / compressed_sha
    snap_dir.mkdir()
    db_path = snap_dir / "mondo.sqlite"
    expanded_sha = _create_sqlite(db_path, schema_version="3")

    spec = ImmutableReleaseSpec(
        release_tag="2026-12-01",
        compressed_sha256=compressed_sha,
        expanded_sha256=expanded_sha,
        database_name="mondo.sqlite",
        compatible_schema_versions=frozenset({"3"}),
    )

    ident_path = write_immutable_identity(snap_dir, spec)
    assert ident_path == snap_dir / IMMUTABLE_IDENTITY_NAME
    assert (ident_path.stat().st_mode & 0o777) == 0o444

    cache: set[tuple[str, int, int, int, str]] = set()
    result = verify_immutable_identity(db_path, spec, cache=cache)
    assert result == expected_immutable_identity(spec)
    assert result == {"release_tag": "2026-12-01", "digest": f"sha256:{compressed_sha}"}
    assert len(cache) == 1
    # Second call hits stat cache cleanly
    assert verify_immutable_identity(db_path, spec, cache=cache) == result


def test_immutable_v1_detects_tamper_and_schema_mismatch(tmp_path: Path) -> None:
    compressed_sha = "b" * 64
    snap_dir = tmp_path / compressed_sha
    snap_dir.mkdir()
    db_path = snap_dir / "hgnc.sqlite"
    expanded_sha = _create_sqlite(db_path, schema_version="1")

    spec = ImmutableReleaseSpec(
        release_tag="v2026.12.01",
        compressed_sha256=compressed_sha,
        expanded_sha256=expanded_sha,
        database_name="hgnc.sqlite",
        compatible_schema_versions=frozenset({"1"}),
    )
    write_immutable_identity(snap_dir, spec)

    # Incompatible schema version fails
    bad_schema_spec = ImmutableReleaseSpec(
        release_tag=spec.release_tag,
        compressed_sha256=spec.compressed_sha256,
        expanded_sha256=spec.expanded_sha256,
        database_name=spec.database_name,
        compatible_schema_versions=frozenset({"99"}),
    )
    with pytest.raises(RuntimeDataIdentityError, match="schema_version"):
        verify_immutable_identity(db_path, bad_schema_spec)

    # Tampering with SQLite file fails digest verification
    orig_bytes = db_path.read_bytes()
    db_path.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0xFF]))
    with pytest.raises(RuntimeDataIdentityError, match="expanded_sha256 mismatch"):
        verify_immutable_identity(db_path, spec)

    # Non-SQLite file fails header check
    db_path.write_bytes(b"not a sqlite file at all")
    with pytest.raises(RuntimeDataIdentityError, match="not a SQLite database"):
        verify_immutable_identity(db_path, spec)

    # Restore DB, then tamper with identity.json
    db_path.write_bytes(orig_bytes)
    ident_path = snap_dir / IMMUTABLE_IDENTITY_NAME
    os.chmod(ident_path, 0o644)
    ident_path.write_text(
        json.dumps(
            {
                "release_tag": "v2026.12.02",
                "compressed_sha256": compressed_sha,
                "expanded_sha256": expanded_sha,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeDataIdentityError, match="does not match pin"):
        verify_immutable_identity(db_path, spec)
