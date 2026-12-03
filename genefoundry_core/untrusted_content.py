"""Typed structural fencing for externally sourced prose (Response-Envelope v1.1)."""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from genefoundry_core.envelope import UntrustedTextLimitError

FORBIDDEN_CODEPOINTS = frozenset(
    {
        *range(0x0000, 0x0009),
        *range(0x000B, 0x000D),
        *range(0x000E, 0x0020),
        *range(0x007F, 0x00A0),
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0xFEFF,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    }
)

MAX_MESSAGE_CHARS = 280
DEFAULT_MAX_TEXT_BYTES = 2_097_152  # 2 MiB per fenced object
DEFAULT_MAX_OBJECTS = 128
DEFAULT_MAX_TOTAL_TEXT_BYTES = 8_388_608  # 8 MiB per response
DEFAULT_MAX_NESTING_DEPTH = 8

__all__ = [
    "DEFAULT_MAX_NESTING_DEPTH",
    "DEFAULT_MAX_OBJECTS",
    "DEFAULT_MAX_TEXT_BYTES",
    "DEFAULT_MAX_TOTAL_TEXT_BYTES",
    "FORBIDDEN_CODEPOINTS",
    "MAX_MESSAGE_CHARS",
    "UntrustedText",
    "UntrustedTextLimitError",
    "UntrustedTextProvenance",
    "bound_rows",
    "bound_untrusted_rows",
    "enforce_nested_untrusted_text_limits",
    "enforce_untrusted_text_limits",
    "fence_untrusted_text",
    "sanitize_message",
]


class UntrustedTextProvenance(BaseModel):
    """Source identity for one fenced external text object."""

    source: str
    record_id: str
    retrieved_at: datetime


class UntrustedText(BaseModel):
    """External prose represented as typed data with digest and provenance."""

    kind: Literal["untrusted_text"] = "untrusted_text"
    text: str
    provenance: UntrustedTextProvenance
    raw_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def fence_untrusted_text(raw: str, *, source: str, record_id: str) -> UntrustedText:
    """NFC-normalize external prose and drop the ratified forbidden code points."""
    normalized = unicodedata.normalize("NFC", raw)
    clean = "".join(char for char in normalized if ord(char) not in FORBIDDEN_CODEPOINTS)
    return UntrustedText(
        text=clean,
        provenance=UntrustedTextProvenance(
            source=source,
            record_id=record_id,
            retrieved_at=datetime.now(UTC),
        ),
        raw_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
    )


def sanitize_message(text: str, *, max_chars: int = MAX_MESSAGE_CHARS) -> str:
    """Strip forbidden control/zero-width/bidi/NUL code points and cap length."""
    clean = "".join(char for char in text if ord(char) not in FORBIDDEN_CODEPOINTS)
    return clean[:max_chars]


def enforce_untrusted_text_limits(
    objects: Sequence[UntrustedText],
    *,
    max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
    max_objects: int = DEFAULT_MAX_OBJECTS,
    max_total_text_bytes: int = DEFAULT_MAX_TOTAL_TEXT_BYTES,
) -> None:
    """Raise :class:`UntrustedTextLimitError` if fenced objects exceed any v1.1 ceiling."""
    if len(objects) > max_objects:
        raise UntrustedTextLimitError(
            f"untrusted object count {len(objects)} exceeds ceiling {max_objects}"
        )
    total = 0
    for obj in objects:
        size = len(obj.text.encode("utf-8"))
        if size > max_text_bytes:
            raise UntrustedTextLimitError(
                f"untrusted text {size} bytes exceeds per-object ceiling {max_text_bytes}"
            )
        total += size
    if total > max_total_text_bytes:
        raise UntrustedTextLimitError(
            f"untrusted total {total} bytes exceeds ceiling {max_total_text_bytes}"
        )


def enforce_nested_untrusted_text_limits(
    payload: Any,
    *,
    max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
    max_objects: int = DEFAULT_MAX_OBJECTS,
    max_total_text_bytes: int = DEFAULT_MAX_TOTAL_TEXT_BYTES,
    max_depth: int = DEFAULT_MAX_NESTING_DEPTH,
) -> int:
    """Walk a nested payload, enforcing v1.1 depth, count, per-object, and total ceilings.

    Recognizes both :class:`UntrustedText` models and serialized ``{"kind": "untrusted_text"}``
    mappings. Raises :class:`UntrustedTextLimitError` on any violation (including nested
    ``UntrustedText`` beyond ``max_depth``) and returns the number of fenced objects validated.
    """
    count = 0
    total = 0

    def _record_text(text: str) -> None:
        nonlocal count, total
        count += 1
        if count > max_objects:
            raise UntrustedTextLimitError(
                f"untrusted object count {count} exceeds ceiling {max_objects}"
            )
        size = len(text.encode("utf-8"))
        if size > max_text_bytes:
            raise UntrustedTextLimitError(
                f"untrusted text {size} bytes exceeds per-object ceiling {max_text_bytes}"
            )
        total += size
        if total > max_total_text_bytes:
            raise UntrustedTextLimitError(
                f"untrusted total {total} bytes exceeds ceiling {max_total_text_bytes}"
            )

    def _walk(node: Any, depth: int) -> None:
        if isinstance(node, UntrustedText):
            if depth > max_depth:
                raise UntrustedTextLimitError(
                    f"untrusted object nesting depth {depth} exceeds ceiling {max_depth}"
                )
            _record_text(node.text)
            return
        if isinstance(node, Mapping) and node.get("kind") == "untrusted_text":
            if depth > max_depth:
                raise UntrustedTextLimitError(
                    f"untrusted object nesting depth {depth} exceeds ceiling {max_depth}"
                )
            text = node.get("text")
            if not isinstance(text, str):
                raise UntrustedTextLimitError("untrusted_text object missing string 'text' field")
            _record_text(text)
            return
        if depth > max_depth + 32:
            raise UntrustedTextLimitError(
                f"payload container nesting depth {depth} exceeds safe traversal bound"
            )
        if isinstance(node, BaseModel):
            for field_name in type(node).model_fields:
                _walk(getattr(node, field_name), depth + 1)
        elif isinstance(node, Mapping):
            for value in node.values():
                _walk(value, depth + 1)
        elif isinstance(node, list | tuple):
            for item in node:
                _walk(item, depth + 1)

    _walk(payload, 0)
    return count


def bound_untrusted_rows[Row](
    rows: Sequence[tuple[Row, Sequence[UntrustedText]]],
    *,
    max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
    max_objects: int = DEFAULT_MAX_OBJECTS,
    max_total_text_bytes: int = DEFAULT_MAX_TOTAL_TEXT_BYTES,
) -> tuple[list[Row], int]:
    """Keep leading whole rows whose fenced objects fit the v1.1 ceilings.

    Returns ``(kept_rows, omitted_count)`` so callers can flag ``truncated=True``
    whenever ``omitted_count > 0``. A single row exceeding any ceiling raises
    :class:`UntrustedTextLimitError`.
    """
    count = total = 0
    for idx, (_, fenced) in enumerate(rows):
        enforce_untrusted_text_limits(
            fenced,
            max_text_bytes=max_text_bytes,
            max_objects=max_objects,
            max_total_text_bytes=max_total_text_bytes,
        )
        size = sum(len(obj.text.encode("utf-8")) for obj in fenced)
        if count + len(fenced) > max_objects or total + size > max_total_text_bytes:
            return [row for row, _ in rows[:idx]], len(rows) - idx
        count += len(fenced)
        total += size
    return [row for row, _ in rows], 0


bound_rows = bound_untrusted_rows
