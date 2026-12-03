"""Standardized in-process runtime metrics for the MCP tool surface (stdlib only).

Matches the 11-repo fleet API (``record``, ``snapshot``, ``reset``) with a
thread-safe rolling latency window so memory stays bounded.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from typing import Any

#: Rolling latency window. Percentiles are computed over the most recent calls;
#: counters (``requests``/``errors``) are cumulative for the process lifetime.
MAX_SAMPLES = 1024
_MAX_SAMPLES = MAX_SAMPLES

#: Minimum request count before ``error_rate`` is reported (withheld as ``None``
#: below this threshold so 1-2 errors on a handful of calls do not read as noise).
ERROR_RATE_MIN_SAMPLE = 20
_ERROR_RATE_MIN_SAMPLE = ERROR_RATE_MIN_SAMPLE

__all__ = [
    "ERROR_RATE_MIN_SAMPLE",
    "MAX_SAMPLES",
    "MetricsCollector",
    "record",
    "reset",
    "snapshot",
]


def _percentile(sorted_vals: list[int], q: float) -> int:
    """Nearest-rank percentile of a pre-sorted list (0 for an empty window)."""
    if not sorted_vals:
        return 0
    rank = max(0, math.ceil(q / 100 * len(sorted_vals)) - 1)
    return sorted_vals[min(rank, len(sorted_vals) - 1)]


class MetricsCollector:
    """Thread-safe counters plus a bounded latency window."""

    def __init__(
        self,
        *,
        max_samples: int = MAX_SAMPLES,
        error_rate_min_sample: int = ERROR_RATE_MIN_SAMPLE,
    ) -> None:
        self._max_samples = max(1, max_samples)
        self._error_rate_min_sample = max(1, error_rate_min_sample)
        self._lock = threading.Lock()
        self._latencies: deque[int] = deque(maxlen=self._max_samples)
        self._requests = 0
        self._errors = 0
        self._per_tool: dict[str, dict[str, int]] = {}

    def record(self, tool: str, elapsed_ms: int, *, ok: bool) -> None:
        """Record one tool call's latency and success/failure outcome."""
        with self._lock:
            self._requests += 1
            self._latencies.append(max(0, int(elapsed_ms)))
            tally = self._per_tool.setdefault(tool, {"requests": 0, "errors": 0})
            tally["requests"] += 1
            if not ok:
                self._errors += 1
                tally["errors"] += 1

    def snapshot(self) -> dict[str, Any]:
        """Return a compact, JSON-safe view of current runtime metrics."""
        with self._lock:
            requests = self._requests
            errors = self._errors
            samples = sorted(self._latencies)
            per_tool = {k: dict(v) for k, v in sorted(self._per_tool.items())}
        report_rate = requests >= self._error_rate_min_sample
        return {
            "requests": requests,
            "errors": errors,
            "error_rate": round(errors / requests, 4) if report_rate else None,
            "latency_ms": {
                "p50": _percentile(samples, 50),
                "p95": _percentile(samples, 95),
                "p99": _percentile(samples, 99),
                "max": samples[-1] if samples else 0,
                "sampled": len(samples),
            },
            "per_tool": per_tool,
        }

    def reset(self) -> None:
        """Clear all counters and the latency window (test/process boundary)."""
        with self._lock:
            self._latencies.clear()
            self._requests = 0
            self._errors = 0
            self._per_tool.clear()


_METRICS = MetricsCollector()


def record(tool: str, elapsed_ms: int, *, ok: bool) -> None:
    """Record one tool call into the process-wide collector."""
    _METRICS.record(tool, elapsed_ms, ok=ok)


def snapshot() -> dict[str, Any]:
    """Return the process-wide runtime snapshot."""
    return _METRICS.snapshot()


def reset() -> None:
    """Reset the process-wide collector."""
    _METRICS.reset()
