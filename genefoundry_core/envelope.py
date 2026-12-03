"""Shared Response-Envelope v1 / v1.2 / v1.3 invariants (stdlib only on import).

FastMCP ``ToolResult`` / MCP ``TextContent`` imports are deferred to
:func:`build_error_tool_result` so importing this module never pulls in FastMCP
or Pydantic.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, cast, get_args

ErrorCode = Literal[
    "invalid_input",
    "not_found",
    "ambiguous_query",
    "upstream_unavailable",
    "rate_limited",
    "internal",
]

EvidenceState = Literal[
    "found",
    "absent_confirmed",
    "incomplete_truncated",
    "upstream_degraded",
]

ERROR_CODES: frozenset[str] = frozenset(get_args(ErrorCode))
ERROR_CODE_ALIASES: dict[str, str] = {
    "data_unavailable": "upstream_unavailable",
    "internal_error": "internal",
}
RETRYABLE_CODES: frozenset[str] = frozenset({"rate_limited", "upstream_unavailable"})
UNSAFE_FOR_CLINICAL_USE = True
SAFE_ARG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")

FIXED_ERROR_MESSAGES: dict[str, str] = {
    "invalid_input": "The request arguments were invalid; check the field and retry.",
    "limit_exceeded": "Response exceeded the untrusted-text size/count limit.",
    "not_found": "No matching record was found for the request.",
    "ambiguous_query": "The query matched multiple records; pick one from candidates.",
    "upstream_unavailable": "The upstream data source is temporarily unavailable. Retry shortly.",
    "rate_limited": "Upstream rate limit hit. Retry shortly.",
    "internal": "An internal error occurred. The request was not completed.",
}

PYDANTIC_REASONS: dict[str, str] = {
    "missing": "the argument is required",
    "int_parsing": "expected an integer",
    "int_type": "expected an integer",
    "float_parsing": "expected a number",
    "string_type": "expected a string",
    "bool_parsing": "expected a boolean",
    "list_type": "expected a list",
    "greater_than": "the value is below the allowed minimum",
    "greater_than_equal": "the value is below the allowed minimum",
    "less_than": "the value is above the allowed maximum",
    "less_than_equal": "the value is above the allowed maximum",
    "enum": "the value is not one of the allowed options",
    "extra_forbidden": "the argument is not recognized",
}

_DEGRADED_ERROR_CODES = frozenset(
    {
        "upstream_unavailable",
        "upstream_timeout",
        "upstream_error",
        "rate_limited",
        "service_unavailable",
        "timeout",
        "circuit_open",
        "data_unavailable",
        "unavailable",
    }
)
_ABSENT_ERROR_CODES = frozenset({"not_found"})
_NON_EVIDENCE_ERROR_CODES = frozenset(
    {"invalid_input", "validation_error", "bad_request", "unauthorized", "forbidden"}
)
_EVIDENCE_LIST_KEYS = (
    "results",
    "items",
    "records",
    "hits",
    "variants",
    "diseases",
    "terms",
    "genes",
)

__all__ = [
    "ERROR_CODES",
    "ERROR_CODE_ALIASES",
    "FIXED_ERROR_MESSAGES",
    "PYDANTIC_REASONS",
    "RETRYABLE_CODES",
    "SAFE_ARG_NAME_RE",
    "UNSAFE_FOR_CLINICAL_USE",
    "ErrorCode",
    "EvidenceState",
    "McpErrorContext",
    "McpToolError",
    "UntrustedTextLimitError",
    "build_error_tool_result",
    "canon_error_code",
    "clamp_error_code",
    "classify_core_exception",
    "classify_evidence_state",
    "elapsed_ms",
    "new_request_id",
    "recovery_action",
    "request_id",
]


class UntrustedTextLimitError(ValueError):
    """A fenced object or response exceeded a Response-Envelope v1.1 ceiling.

    Defined here (stdlib-only) and re-exported by
    :mod:`genefoundry_core.untrusted_content` so envelope classifiers can always
    map limit breaches to ``invalid_input`` without pulling in Pydantic.
    """


def clamp_error_code(code: str) -> ErrorCode:
    """Strictly clamp any unknown/legacy code to ``internal`` (no alias folding)."""
    return cast("ErrorCode", code) if code in ERROR_CODES else "internal"


def canon_error_code(
    code: str,
    *,
    aliases: Mapping[str, str] | None = ERROR_CODE_ALIASES,
) -> ErrorCode:
    """Coerce any code onto the closed six-value Response-Envelope v1 enum."""
    mapped = aliases.get(code, code) if aliases else code
    return clamp_error_code(mapped)


def recovery_action(
    error_code: str,
    *,
    retryable: bool | None = None,
    explicit: str | None = None,
) -> str:
    """Derive a consistent ``recovery_action`` hint that never contradicts ``retryable``."""
    is_retryable = (error_code in RETRYABLE_CODES) if retryable is None else retryable
    if is_retryable:
        return "retry_backoff"
    if explicit and explicit != "retry_backoff":
        return explicit
    if error_code in {"invalid_input", "not_found", "ambiguous_query"}:
        return "reformulate_input"
    return "switch_tool"


def request_id() -> str:
    """Return a compact 12-hex per-call trace identifier."""
    return uuid.uuid4().hex[:12]


new_request_id = request_id


def elapsed_ms(start: float) -> int:
    """Return rounded non-negative integer milliseconds elapsed since ``start``."""
    return max(0, round((time.perf_counter() - start) * 1000))


@dataclass
class McpErrorContext:
    """Per-call context so envelopes can name the failing tool and recovery."""

    tool_name: str
    fallback: dict[str, Any] | None = field(default=None)
    arguments: dict[str, Any] = field(default_factory=dict)
    response_mode: str = "standard"


class McpToolError(Exception):
    """Raised inside a tool body to emit a canonical error code and safe message."""

    def __init__(self, *, error_code: ErrorCode, message: str, **extra: object) -> None:
        super().__init__(message)
        self.error_code: ErrorCode = canon_error_code(error_code)
        self.message = message
        self.extra: dict[str, object] = dict(extra)


def classify_core_exception(
    exc: BaseException,
    *,
    fixed_messages: Mapping[str, str] = FIXED_ERROR_MESSAGES,
) -> tuple[ErrorCode, str] | None:
    """Classify core SDK exceptions into ``(error_code, client_safe_message)``.

    Maps :class:`UntrustedTextLimitError` to ``invalid_input`` (never ``internal``)
    and coerces :class:`McpToolError` onto the closed six-value enum. Returns
    ``None`` for repo-specific exceptions so callers can layer domain rules.
    """
    if isinstance(exc, UntrustedTextLimitError):
        return (
            "invalid_input",
            fixed_messages.get("limit_exceeded", FIXED_ERROR_MESSAGES["limit_exceeded"]),
        )
    if isinstance(exc, McpToolError):
        code = canon_error_code(exc.error_code)
        return code, fixed_messages.get(code, FIXED_ERROR_MESSAGES["internal"])
    return None


def classify_evidence_state(
    payload: Mapping[str, Any], *, is_error: bool = False
) -> tuple[EvidenceState | None, str | None]:
    """Classify a GeneFoundry response envelope into a v1.3 ``evidence_state``.

    Distinguishes ``found``, ``absent_confirmed``, ``incomplete_truncated``, and
    ``upstream_degraded`` so callers never mistake truncated slices or upstream
    outages for confirmed biological absence.
    """
    error_code = payload.get("error_code")
    if error_code is None and isinstance(payload.get("error"), Mapping):
        err_obj = payload["error"]
        error_code = err_obj.get("code") or err_obj.get("error_code")
    if isinstance(error_code, str):
        code = error_code.strip().lower()
        if code in _NON_EVIDENCE_ERROR_CODES:
            return None, None
        if code in _DEGRADED_ERROR_CODES or payload.get("retryable") is True:
            return (
                "upstream_degraded",
                "Backend failed or timed out; do not interpret this error as biological absence.",
            )
        if code in _ABSENT_ERROR_CODES:
            return "absent_confirmed", None
        return None, None

    if is_error or payload.get("success") is False or payload.get("isError") is True:
        return (
            "upstream_degraded",
            "Backend returned an error response; do not interpret this as biological absence.",
        )

    raw_meta = payload.get("_meta")
    meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
    raw_pag = meta.get("pagination")
    pagination: Mapping[str, Any] = raw_pag if isinstance(raw_pag, Mapping) else {}
    raw_inner = payload.get("result")
    inner: Mapping[str, Any] | None = raw_inner if isinstance(raw_inner, Mapping) else None

    truncated = bool(
        payload.get("truncated") is True
        or pagination.get("has_more") is True
        or (inner is not None and inner.get("truncated") is True)
    )
    total = payload.get("total")
    if total is None:
        total = pagination.get("total_count")
    if total is None and inner is not None:
        total = inner.get("total")

    if truncated:
        note = (
            f"Partial slice returned (total={total}). "
            "Absence from this slice does not prove absence from the source."
            if total is not None
            else "Partial slice returned. "
            "Absence from this slice does not prove absence from the source."
        )
        return "incomplete_truncated", note

    if isinstance(total, int) and not isinstance(total, bool) and total == 0:
        return "absent_confirmed", None

    containers: list[Mapping[str, Any]] = [payload]
    if inner is not None:
        containers.append(inner)
    for container in containers:
        for key in _EVIDENCE_LIST_KEYS:
            val = container.get(key)
            if isinstance(val, list):
                if len(val) == 0:
                    return "absent_confirmed", None
                return "found", None

    if "result" in payload and payload["result"] is None:
        return "absent_confirmed", None

    if "result" in payload or "results" in payload:
        return "found", None

    return None, None


def build_error_tool_result(envelope: dict[str, Any]) -> Any:
    """Wrap a structured error envelope in a FastMCP ``ToolResult`` with ``is_error=True``."""
    from fastmcp.tools import ToolResult
    from mcp.types import TextContent

    return ToolResult(
        structured_content=envelope,
        content=[TextContent(type="text", text=json.dumps(envelope))],
        is_error=True,
    )
