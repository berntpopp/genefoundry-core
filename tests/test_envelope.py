"""Tests for genefoundry_core.envelope (Response-Envelope v1.2/v1.3 invariants)."""

from __future__ import annotations

import json
import re
import time

from genefoundry_core import untrusted_content
from genefoundry_core.envelope import (
    ERROR_CODES,
    UNSAFE_FOR_CLINICAL_USE,
    McpErrorContext,
    McpToolError,
    UntrustedTextLimitError,
    build_error_tool_result,
    canon_error_code,
    clamp_error_code,
    classify_core_exception,
    classify_evidence_state,
    elapsed_ms,
    new_request_id,
    recovery_action,
    request_id,
)


def test_request_id_and_elapsed_ms() -> None:
    assert new_request_id is request_id
    r1 = request_id()
    r2 = request_id()
    assert re.fullmatch(r"[0-9a-f]{12}", r1)
    assert re.fullmatch(r"[0-9a-f]{12}", r2)
    assert r1 != r2

    start = time.perf_counter() - 0.025
    ms = elapsed_ms(start)
    assert isinstance(ms, int)
    assert ms >= 20
    # Future timestamp clamped to non-negative
    assert elapsed_ms(time.perf_counter() + 10.0) == 0
    assert UNSAFE_FOR_CLINICAL_USE is True


def test_clamp_vs_canon_error_code() -> None:
    for code in ERROR_CODES:
        assert clamp_error_code(code) == code
        assert canon_error_code(code) == code

    # clamp is strict (no alias folding: matches hgnc-link contract)
    assert clamp_error_code("data_unavailable") == "internal"
    assert clamp_error_code("internal_error") == "internal"
    assert clamp_error_code("made_up") == "internal"

    # canon folds aliases (matches mondo-link / cbioportal-link contract)
    assert canon_error_code("data_unavailable") == "upstream_unavailable"
    assert canon_error_code("internal_error") == "internal"
    assert canon_error_code("unknown_code") == "internal"
    assert canon_error_code("data_unavailable", aliases=None) == "internal"


def test_recovery_action_never_contradicts_retryable() -> None:
    assert recovery_action("rate_limited") == "retry_backoff"
    assert recovery_action("upstream_unavailable") == "retry_backoff"
    assert recovery_action("invalid_input") == "reformulate_input"
    assert recovery_action("not_found") == "reformulate_input"
    assert recovery_action("ambiguous_query") == "reformulate_input"
    assert recovery_action("internal") == "switch_tool"
    # Non-retryable override blocks retry_backoff
    assert recovery_action("upstream_unavailable", retryable=False) == "switch_tool"
    assert (
        recovery_action("upstream_unavailable", retryable=False, explicit="retry_backoff")
        == "switch_tool"
    )
    assert recovery_action("internal", retryable=False, explicit="use_other_id") == "use_other_id"


def test_untrusted_text_limit_error_maps_to_invalid_input() -> None:
    assert untrusted_content.UntrustedTextLimitError is UntrustedTextLimitError

    exc = UntrustedTextLimitError("untrusted object count 129 exceeds ceiling 128")
    classified = classify_core_exception(exc)
    assert classified is not None
    code, msg = classified
    assert code == "invalid_input"
    assert "untrusted-text" in msg

    tool_err = McpToolError(
        error_code="data_unavailable",  # type: ignore[arg-type]
        message="raw detail",
        hint="x",
    )
    assert tool_err.error_code == "upstream_unavailable"
    assert tool_err.extra == {"hint": "x"}
    tc = classify_core_exception(tool_err)
    assert tc is not None
    assert tc[0] == "upstream_unavailable"
    assert "raw detail" not in tc[1]

    assert classify_core_exception(KeyError("unrelated")) is None


def test_classify_evidence_state_covers_all_v1_3_states() -> None:
    assert classify_evidence_state({"success": True, "result": {"id": "MONDO:0000001"}}) == (
        "found",
        None,
    )
    assert classify_evidence_state({"success": True, "results": [{"id": "1"}]}) == ("found", None)
    assert classify_evidence_state(
        {"success": True, "results": [], "total": 0, "truncated": False}
    ) == ("absent_confirmed", None)
    assert classify_evidence_state({"success": True, "result": None}) == ("absent_confirmed", None)
    assert classify_evidence_state({"success": False, "error_code": "not_found"}) == (
        "absent_confirmed",
        None,
    )

    state, note = classify_evidence_state(
        {"success": True, "results": [{"id": "1"}], "total": 50, "truncated": True}
    )
    assert state == "incomplete_truncated"
    assert note is not None and "total=50" in note

    state_pag, _ = classify_evidence_state(
        {"success": True, "results": [{"id": "1"}], "_meta": {"pagination": {"has_more": True}}}
    )
    assert state_pag == "incomplete_truncated"

    deg_state, deg_note = classify_evidence_state(
        {"success": False, "error_code": "upstream_unavailable", "retryable": True},
        is_error=True,
    )
    assert deg_state == "upstream_degraded"
    assert deg_note is not None

    # Generic error without error_code -> upstream_degraded
    err_state, _ = classify_evidence_state({"success": False}, is_error=True)
    assert err_state == "upstream_degraded"

    # Non-evidence client errors return (None, None)
    assert classify_evidence_state({"success": False, "error_code": "invalid_input"}) == (
        None,
        None,
    )
    assert classify_evidence_state({"error": {"code": "unauthorized"}}) == (None, None)


def test_error_context_and_build_error_tool_result() -> None:
    ctx = McpErrorContext(tool_name="get_gene", arguments={"symbol": "BRCA1"})
    assert ctx.tool_name == "get_gene"
    assert ctx.response_mode == "standard"

    envelope = {
        "success": False,
        "error_code": "invalid_input",
        "message": "Invalid argument.",
        "_meta": {"tool": "get_gene", "unsafe_for_clinical_use": True},
    }
    res = build_error_tool_result(envelope)
    assert res.is_error is True
    assert res.structured_content == envelope
    assert json.loads(res.content[0].text) == envelope
