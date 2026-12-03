"""Tests for genefoundry_core.untrusted_content (Response-Envelope v1.1)."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from pydantic import BaseModel

from genefoundry_core.untrusted_content import (
    DEFAULT_MAX_NESTING_DEPTH,
    DEFAULT_MAX_OBJECTS,
    DEFAULT_MAX_TEXT_BYTES,
    DEFAULT_MAX_TOTAL_TEXT_BYTES,
    MAX_MESSAGE_CHARS,
    UntrustedText,
    UntrustedTextLimitError,
    bound_rows,
    bound_untrusted_rows,
    enforce_nested_untrusted_text_limits,
    enforce_untrusted_text_limits,
    fence_untrusted_text,
    sanitize_message,
)


def test_default_ceilings_match_v1_1_standard() -> None:
    assert DEFAULT_MAX_OBJECTS == 128
    assert DEFAULT_MAX_TEXT_BYTES == 2_097_152
    assert DEFAULT_MAX_TOTAL_TEXT_BYTES == 8_388_608
    assert DEFAULT_MAX_NESTING_DEPTH == 8
    assert MAX_MESSAGE_CHARS == 280
    assert bound_rows is bound_untrusted_rows


def test_fence_nfc_normalization_sanitization_and_raw_digest() -> None:
    # NFD e + combining acute + C0 NUL + C1 0x85 + ZWSP + bidi RLO + preserved tab/newline/scientific
    raw = "e\u0301\x00\x07\x7f\x85\u200b\u200d\u2060\ufeff\u202e\u2066\t\n\rµM ≥ β"
    fenced = fence_untrusted_text(raw, source="pubtator", record_id="PMID:123")
    assert fenced.kind == "untrusted_text"
    assert fenced.text == "\u00e9\t\n\rµM ≥ β"
    assert fenced.raw_sha256 == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert fenced.provenance.source == "pubtator"
    assert fenced.provenance.record_id == "PMID:123"
    assert fenced.provenance.retrieved_at.tzinfo is not None


def test_sanitize_message_strips_forbidden_and_caps_length() -> None:
    dirty = "abc\x00\u200b\u202edef" + ("x" * 400)
    clean = sanitize_message(dirty)
    assert len(clean) == MAX_MESSAGE_CHARS
    assert clean.startswith("abcdef")
    assert "\x00" not in clean
    assert "\u200b" not in clean
    assert "\u202e" not in clean
    assert sanitize_message("hello\x00world", max_chars=5) == "hello"


def test_enforce_limits_rejects_count_per_object_and_total_breaches() -> None:
    sample = fence_untrusted_text("ok", source="s", record_id="r")
    enforce_untrusted_text_limits([sample] * DEFAULT_MAX_OBJECTS)

    with pytest.raises(UntrustedTextLimitError, match="object count"):
        enforce_untrusted_text_limits([sample] * (DEFAULT_MAX_OBJECTS + 1))

    big = fence_untrusted_text("a" * 100, source="s", record_id="r")
    with pytest.raises(UntrustedTextLimitError, match="per-object ceiling"):
        enforce_untrusted_text_limits([big], max_text_bytes=50)

    med = fence_untrusted_text("a" * 40, source="s", record_id="r")
    with pytest.raises(UntrustedTextLimitError, match="total"):
        enforce_untrusted_text_limits([med, med, med], max_text_bytes=50, max_total_text_bytes=100)


def test_enforce_nested_limits_models_dicts_and_depth_ceiling() -> None:
    class _Wrapper(BaseModel):
        items: list[dict[str, Any]]

    u1 = fence_untrusted_text("alpha", source="clinvar", record_id="1")
    u2 = fence_untrusted_text("beta", source="clinvar", record_id="2").model_dump(mode="json")
    payload = _Wrapper(items=[{"a": u1}, {"b": u2}])
    assert enforce_nested_untrusted_text_limits(payload) == 2

    # Exactly at depth 8 passes
    node: Any = u1
    for _ in range(DEFAULT_MAX_NESTING_DEPTH):
        node = {"nested": node}
    assert enforce_nested_untrusted_text_limits(node) == 1

    # Depth 9 fails with UntrustedTextLimitError
    too_deep: Any = {"nested": node}
    with pytest.raises(UntrustedTextLimitError, match="nesting depth"):
        enforce_nested_untrusted_text_limits(too_deep)

    # Nested serialized dicts exceeding object count fail
    many = [{"x": u2} for _ in range(5)]
    with pytest.raises(UntrustedTextLimitError, match="object count"):
        enforce_nested_untrusted_text_limits(many, max_objects=4)

    # Nested serialized dict with oversized text fails
    oversized_dict = {"nested": {"kind": "untrusted_text", "text": "x" * 64}}
    with pytest.raises(UntrustedTextLimitError, match="per-object ceiling"):
        enforce_nested_untrusted_text_limits(oversized_dict, max_text_bytes=32)


def test_bound_rows_keeps_whole_rows_and_raises_on_single_oversized_row() -> None:
    u_small = fence_untrusted_text("12345", source="s", record_id="r")
    rows: list[tuple[str, list[UntrustedText]]] = [
        ("row1", [u_small, u_small]),
        ("row2", [u_small, u_small]),
        ("row3", [u_small]),
    ]
    kept, omitted = bound_rows(rows, max_objects=4, max_total_text_bytes=100)
    assert kept == ["row1", "row2"]
    assert omitted == 1

    kept_bytes, omitted_bytes = bound_rows(rows, max_objects=10, max_total_text_bytes=12)
    assert kept_bytes == ["row1"]
    assert omitted_bytes == 2

    oversized_row = [("huge", [fence_untrusted_text("x" * 50, source="s", record_id="r")])]
    with pytest.raises(UntrustedTextLimitError):
        bound_rows(oversized_row, max_text_bytes=20)
