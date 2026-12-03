"""Canonical GeneFoundry runtime data identity verifiers and writers (stdlib only).

Supports both ratified on-disk contracts as separate explicit helpers:

1. ``manifest-v1`` (``data-identity-manifest.json``): directory inventory with sorted
   ``inputs[]`` (``path``, ``size_bytes``, ``sha256``), symlink rejection, and whole-tree
   exact-set verification.
2. ``immutable-v1`` (``identity.json``): single immutable SQLite snapshot keyed by
   ``compressed_sha256`` directory name, verifying ``identity.json``, SQLite magic bytes,
   ``expanded_sha256``, and optional ``meta.schema_version``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import cast

MANIFEST_NAME = "data-identity-manifest.json"
IMMUTABLE_IDENTITY_NAME = "identity.json"

_MANIFEST_KEYS = frozenset({"schema_version", "release_tag", "inputs"})
_INPUT_KEYS = frozenset({"path", "size_bytes", "sha256"})
_IMMUTABLE_KEYS = frozenset({"release_tag", "compressed_sha256", "expanded_sha256"})
_RELEASE_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MUTABLE_RELEASE_TAGS = frozenset({"latest", "main", "master", "head", "stable", "current"})
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_SQLITE_HEADER = b"SQLite format 3\x00"
_STREAM_CHUNK = 1024 * 1024

__all__ = [
    "IMMUTABLE_IDENTITY_NAME",
    "MANIFEST_NAME",
    "ImmutableReleaseSpec",
    "RuntimeDataIdentityError",
    "build_identity_manifest",
    "build_immutable_identity",
    "canonical_json_bytes",
    "expected_immutable_identity",
    "identity_digest",
    "verify_immutable_identity",
    "verify_runtime_identity",
    "write_identity_manifest",
    "write_immutable_identity",
]


class RuntimeDataIdentityError(ValueError):
    """A materialized data root cannot prove its runtime identity."""


def canonical_json_bytes(value: object) -> bytes:
    """Serialize a value as canonical UTF-8 JSON for identity hashing."""
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def identity_digest(manifest: object) -> str:
    """Return the ``sha256:<hex>`` digest of one canonical identity manifest."""
    return f"sha256:{hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()}"


def _sha256_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size_bytes = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_STREAM_CHUNK), b""):
            size_bytes += len(chunk)
            digest.update(chunk)
    return size_bytes, digest.hexdigest()


def _fsync_dir(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_write_readonly(destination: Path, payload: bytes) -> None:
    root = destination.parent
    temporary = root / f".{destination.name}.tmp-{os.getpid()}"
    temporary.unlink(missing_ok=True)
    try:
        with temporary.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fchmod(stream.fileno(), 0o444)
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        _fsync_dir(root)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _resolved_root(root: Path) -> Path:
    if root.is_symlink():
        raise RuntimeDataIdentityError(f"materialized data root is a symlink: {root}")
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise RuntimeDataIdentityError(f"materialized data root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise RuntimeDataIdentityError(f"materialized data root is not a directory: {root}")
    return resolved


def _validated_release_tag(value: object) -> str:
    if type(value) is not str or not _RELEASE_TAG.fullmatch(value):
        raise RuntimeDataIdentityError(
            "release_tag must use only letters, digits, dots, underscores, and hyphens "
            "and contain at most 128 characters"
        )
    if value.lower() in _MUTABLE_RELEASE_TAGS:
        raise RuntimeDataIdentityError("release_tag must be immutable")
    return value


def _validated_sha256(value: object, label: str) -> str:
    if type(value) is not str or not _SHA256_HEX.fullmatch(value):
        raise RuntimeDataIdentityError(
            f"{label} must be exactly 64 lowercase hexadecimal characters"
        )
    return value


def _canonical_relative_path(value: object) -> PurePosixPath:
    if type(value) is not str or not value:
        raise RuntimeDataIdentityError("input path must be a non-empty POSIX string")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or path == PurePosixPath(".")
        or ".." in path.parts
    ):
        raise RuntimeDataIdentityError(
            f"input path is not a canonical relative POSIX path: {value}"
        )
    if path == PurePosixPath(MANIFEST_NAME):
        raise RuntimeDataIdentityError("the identity manifest cannot be an authoritative input")
    return path


def _regular_file(root: Path, relative: PurePosixPath) -> Path:
    candidate = root.joinpath(*relative.parts)
    if candidate.is_symlink():
        raise RuntimeDataIdentityError(f"input path is a symlink alias: {relative.as_posix()}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise RuntimeDataIdentityError(f"input file is missing: {relative.as_posix()}") from exc
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise RuntimeDataIdentityError(
            f"input resolves outside the materialized data root: {relative.as_posix()}"
        ) from exc
    if resolved != candidate:
        raise RuntimeDataIdentityError(
            f"input path uses a symlink or filesystem alias: {relative.as_posix()}"
        )
    if not resolved.is_file():
        raise RuntimeDataIdentityError(f"input is not a regular file: {relative.as_posix()}")
    return resolved


def _build_file_entry(path: Path, relative: PurePosixPath) -> dict[str, object]:
    try:
        size_bytes, sha256_hex = _sha256_file(path)
    except OSError as exc:
        raise RuntimeDataIdentityError(f"input file is unreadable: {relative.as_posix()}") from exc
    return {
        "path": relative.as_posix(),
        "size_bytes": size_bytes,
        "sha256": sha256_hex,
    }


def _build_relative_path(root: Path, file: Path) -> PurePosixPath:
    candidate = root / file if not file.is_absolute() else file
    try:
        lexical_relative = candidate.relative_to(root)
    except ValueError as exc:
        raise RuntimeDataIdentityError(f"input file must be beneath the data root: {file}") from exc
    relative = _canonical_relative_path(lexical_relative.as_posix())
    resolved = _regular_file(root, relative)
    if resolved != candidate:
        raise RuntimeDataIdentityError(f"input path uses a filesystem alias: {file}")
    return relative


def build_identity_manifest(
    root: Path, release_tag: str, files: Sequence[Path]
) -> dict[str, object]:
    """Create the exact manifest-v1 document from regular files beneath one materialized root."""
    resolved_root = _resolved_root(root)
    valid_release_tag = _validated_release_tag(release_tag)
    entries: list[dict[str, object]] = []
    seen: set[str] = set()
    for file in files:
        relative = _build_relative_path(resolved_root, file)
        stored = relative.as_posix()
        if stored in seen:
            raise RuntimeDataIdentityError(f"duplicate input path: {stored}")
        seen.add(stored)
        entries.append(_build_file_entry(_regular_file(resolved_root, relative), relative))
    entries.sort(key=lambda entry: cast(str, entry["path"]))
    return {
        "schema_version": 1,
        "release_tag": valid_release_tag,
        "inputs": entries,
    }


def _require_exact_keys(value: dict[object, object], expected: frozenset[str], label: str) -> None:
    keys = set(value)
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(str(key) for key in keys - expected)
        raise RuntimeDataIdentityError(
            f"{label} has invalid keys (missing={missing}, unexpected={extra})"
        )


def _validated_input(value: object, index: int) -> tuple[PurePosixPath, int, str]:
    if type(value) is not dict:
        raise RuntimeDataIdentityError(f"inputs[{index}] must be an object")
    item = cast(dict[object, object], value)
    _require_exact_keys(item, _INPUT_KEYS, f"inputs[{index}]")
    relative = _canonical_relative_path(item["path"])
    size = item["size_bytes"]
    if type(size) is not int or size < 0:
        raise RuntimeDataIdentityError(f"inputs[{index}].size_bytes must be a non-negative integer")
    digest = _validated_sha256(item["sha256"], f"inputs[{index}].sha256")
    return relative, size, digest


def _load_manifest(root: Path) -> dict[str, object]:
    path = root / MANIFEST_NAME
    if path.is_symlink():
        raise RuntimeDataIdentityError("identity manifest must not be a symlink")
    if not path.is_file():
        raise RuntimeDataIdentityError("identity manifest is missing or is not a regular file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeDataIdentityError("identity manifest is unreadable or invalid JSON") from exc
    if type(value) is not dict:
        raise RuntimeDataIdentityError("identity manifest must be an object")
    manifest = cast(dict[object, object], value)
    _require_exact_keys(manifest, _MANIFEST_KEYS, "identity manifest")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise RuntimeDataIdentityError("identity manifest schema_version must be integer 1")
    if type(manifest["inputs"]) is not list:
        raise RuntimeDataIdentityError("identity manifest inputs must be an array")
    return cast(dict[str, object], manifest)


def _discover_regular_files(root: Path) -> set[str]:
    discovered: set[str] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        relative_directory = directory.relative_to(root).as_posix()
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            location = "." if relative_directory == "." else relative_directory
            raise RuntimeDataIdentityError(
                f"materialized data root inventory failed at: {location}"
            ) from exc
        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError as exc:
                raise RuntimeDataIdentityError(
                    f"materialized data root inventory failed at: {relative}"
                ) from exc
            if stat.S_ISLNK(mode):
                raise RuntimeDataIdentityError(f"unexpected symlink in data root: {relative}")
            if relative == MANIFEST_NAME:
                if not stat.S_ISREG(mode):
                    raise RuntimeDataIdentityError(
                        "identity manifest is missing or is not a regular file"
                    )
                continue
            if stat.S_ISDIR(mode):
                pending.append(path)
            elif stat.S_ISREG(mode):
                discovered.add(relative)
    return discovered


def _verify_file_entries(root: Path, validated: Sequence[tuple[PurePosixPath, int, str]]) -> None:
    for relative, expected_size, expected_digest in validated:
        path = _regular_file(root, relative)
        actual = _build_file_entry(path, relative)
        if actual["size_bytes"] != expected_size:
            raise RuntimeDataIdentityError(f"size_bytes mismatch for input: {relative.as_posix()}")
        if actual["sha256"] != expected_digest:
            raise RuntimeDataIdentityError(f"sha256 mismatch for input: {relative.as_posix()}")


def verify_runtime_identity(root: Path) -> dict[str, str]:
    """Rehash every authoritative manifest-v1 file once and return ``{release_tag, digest}``."""
    resolved_root = _resolved_root(root)
    manifest = _load_manifest(resolved_root)
    release_tag = _validated_release_tag(manifest["release_tag"])
    inputs = cast(list[object], manifest["inputs"])

    validated: list[tuple[PurePosixPath, int, str]] = []
    stored_paths: list[str] = []
    for index, value in enumerate(inputs):
        entry = _validated_input(value, index)
        stored = entry[0].as_posix()
        if stored in stored_paths:
            raise RuntimeDataIdentityError(f"duplicate input path: {stored}")
        stored_paths.append(stored)
        validated.append(entry)
    if stored_paths != sorted(stored_paths):
        raise RuntimeDataIdentityError("identity manifest inputs must be lexically sorted by path")

    _verify_file_entries(resolved_root, validated)

    inventory = set(stored_paths)
    discovered = _discover_regular_files(resolved_root)
    missing = sorted(inventory - discovered)
    if missing:
        raise RuntimeDataIdentityError(f"missing regular file from data root: {missing[0]}")
    extra = sorted(discovered - inventory)
    if extra:
        raise RuntimeDataIdentityError(f"unexpected regular file in data root: {extra[0]}")

    final_manifest = _load_manifest(resolved_root)
    if canonical_json_bytes(final_manifest) != canonical_json_bytes(manifest):
        raise RuntimeDataIdentityError("identity manifest changed during verification")

    return {"release_tag": release_tag, "digest": identity_digest(manifest)}


def write_identity_manifest(root: Path, release_tag: str, files: Sequence[Path]) -> dict[str, str]:
    """Atomically write the read-only manifest-v1 file and verify the root end-to-end."""
    manifest = build_identity_manifest(root, release_tag, files)
    destination = root / MANIFEST_NAME
    payload = canonical_json_bytes(manifest) + b"\n"
    _atomic_write_readonly(destination, payload)
    return verify_runtime_identity(root)


# --- immutable-v1 (single pinned SQLite snapshot + identity.json) -------------------------


@dataclass(frozen=True, slots=True)
class ImmutableReleaseSpec:
    """Configuration pin for an ``immutable-v1`` SQLite snapshot."""

    release_tag: str
    compressed_sha256: str
    expanded_sha256: str
    database_name: str
    compatible_schema_versions: frozenset[str] | frozenset[int] | None = None


def build_immutable_identity(spec: ImmutableReleaseSpec) -> dict[str, str]:
    """Validate and return the canonical ``identity.json`` payload for an immutable snapshot."""
    return {
        "release_tag": _validated_release_tag(spec.release_tag),
        "compressed_sha256": _validated_sha256(spec.compressed_sha256, "compressed_sha256"),
        "expanded_sha256": _validated_sha256(spec.expanded_sha256, "expanded_sha256"),
    }


def expected_immutable_identity(spec: ImmutableReleaseSpec) -> dict[str, str]:
    """Public ``immutable-v1`` release identity derived from validated pin metadata."""
    validated = build_immutable_identity(spec)
    return {
        "release_tag": validated["release_tag"],
        "digest": f"sha256:{validated['compressed_sha256']}",
    }


def write_immutable_identity(directory: Path, spec: ImmutableReleaseSpec) -> Path:
    """Atomically write a read-only ``identity.json`` into one snapshot directory."""
    resolved_dir = _resolved_root(directory)
    payload = canonical_json_bytes(build_immutable_identity(spec)) + b"\n"
    destination = resolved_dir / IMMUTABLE_IDENTITY_NAME
    _atomic_write_readonly(destination, payload)
    return destination


def _read_immutable_identity(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeDataIdentityError("immutable release identity is missing or is a symlink")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeDataIdentityError(
            "immutable release identity is unreadable or invalid"
        ) from exc
    if type(raw) is not dict:
        raise RuntimeDataIdentityError("immutable release identity must be a JSON object")
    data = cast(dict[object, object], raw)
    _require_exact_keys(data, _IMMUTABLE_KEYS, "immutable release identity")
    return {
        "release_tag": _validated_release_tag(data["release_tag"]),
        "compressed_sha256": _validated_sha256(data["compressed_sha256"], "compressed_sha256"),
        "expanded_sha256": _validated_sha256(data["expanded_sha256"], "expanded_sha256"),
    }


def _verify_sqlite_snapshot(database: Path, spec: ImmutableReleaseSpec) -> None:
    try:
        with database.open("rb") as handle:
            if handle.read(len(_SQLITE_HEADER)) != _SQLITE_HEADER:
                raise RuntimeDataIdentityError("immutable snapshot is not a SQLite database")
        _, actual_sha256 = _sha256_file(database)
    except OSError as exc:
        raise RuntimeDataIdentityError("immutable snapshot is unreadable") from exc
    if actual_sha256 != spec.expanded_sha256:
        raise RuntimeDataIdentityError("immutable snapshot expanded_sha256 mismatch")
    if spec.compatible_schema_versions is not None:
        uri = database.resolve().as_uri() + "?mode=ro&immutable=1"
        try:
            connection = sqlite3.connect(uri, uri=True)
            try:
                row = connection.execute("SELECT schema_version FROM meta WHERE id = 1").fetchone()
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise RuntimeDataIdentityError("immutable snapshot metadata query failed") from exc
        if row is None or row[0] not in spec.compatible_schema_versions:
            raise RuntimeDataIdentityError("immutable snapshot schema_version is incompatible")


def verify_immutable_identity(
    database: Path,
    spec: ImmutableReleaseSpec,
    *,
    cache: set[tuple[str, int, int, int, str]] | None = None,
) -> dict[str, str]:
    """Prove that ``database`` is the exact pinned ``immutable-v1`` snapshot."""
    expected_doc = build_immutable_identity(spec)
    try:
        resolved = database.resolve(strict=True)
    except OSError as exc:
        raise RuntimeDataIdentityError("immutable snapshot database is unavailable") from exc
    if (
        resolved.name != spec.database_name
        or not resolved.is_file()
        or resolved.parent.name != expected_doc["compressed_sha256"]
    ):
        raise RuntimeDataIdentityError("database path does not match the pinned immutable release")
    actual_doc = _read_immutable_identity(resolved.parent / IMMUTABLE_IDENTITY_NAME)
    if actual_doc != expected_doc:
        raise RuntimeDataIdentityError("immutable release identity.json does not match pin")
    if cache is not None:
        st = resolved.stat()
        key = (
            str(resolved),
            st.st_ino,
            st.st_size,
            st.st_mtime_ns,
            expected_doc["expanded_sha256"],
        )
        if key not in cache:
            _verify_sqlite_snapshot(resolved, spec)
            cache.add(key)
    else:
        _verify_sqlite_snapshot(resolved, spec)
    return expected_immutable_identity(spec)
