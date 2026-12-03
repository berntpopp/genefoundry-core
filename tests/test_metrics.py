"""Tests for genefoundry_core.metrics."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from genefoundry_core import metrics
from genefoundry_core.metrics import ERROR_RATE_MIN_SAMPLE, MetricsCollector


def test_module_level_fleet_api_and_error_rate_threshold() -> None:
    metrics.reset()
    empty = metrics.snapshot()
    assert empty == {
        "requests": 0,
        "errors": 0,
        "error_rate": None,
        "latency_ms": {"p50": 0, "p95": 0, "p99": 0, "max": 0, "sampled": 0},
        "per_tool": {},
    }

    # Below ERROR_RATE_MIN_SAMPLE (20), error_rate is withheld as None
    for i in range(ERROR_RATE_MIN_SAMPLE - 1):
        metrics.record("search_genes", i + 1, ok=(i != 0))
    below = metrics.snapshot()
    assert below["requests"] == ERROR_RATE_MIN_SAMPLE - 1
    assert below["errors"] == 1
    assert below["error_rate"] is None

    # At 20 requests with 2 errors -> error_rate == 0.1
    metrics.record("get_gene", -5, ok=False)
    at_min = metrics.snapshot()
    assert at_min["requests"] == ERROR_RATE_MIN_SAMPLE
    assert at_min["errors"] == 2
    assert at_min["error_rate"] == 0.1
    # Per-tool keys are sorted and negative elapsed_ms clamped to 0
    assert list(at_min["per_tool"].keys()) == ["get_gene", "search_genes"]
    assert at_min["per_tool"]["get_gene"] == {"requests": 1, "errors": 1}
    assert at_min["latency_ms"]["sampled"] == ERROR_RATE_MIN_SAMPLE
    assert at_min["latency_ms"]["max"] == 19

    metrics.reset()
    assert metrics.snapshot()["requests"] == 0


def test_bounded_rolling_window_and_percentiles() -> None:
    collector = MetricsCollector(max_samples=100, error_rate_min_sample=5)
    # Push 150 values: 1..150 -> window retains 51..150
    for i in range(1, 151):
        collector.record("tool_a", i, ok=True)
    snap = collector.snapshot()
    assert snap["requests"] == 150
    assert snap["errors"] == 0
    assert snap["error_rate"] == 0.0
    assert snap["latency_ms"] == {
        "p50": 100,
        "p95": 145,
        "p99": 149,
        "max": 150,
        "sampled": 100,
    }


def test_concurrent_recording_is_thread_safe() -> None:
    collector = MetricsCollector(max_samples=500)

    def worker(idx: int) -> None:
        collector.record(f"tool_{idx % 4}", idx % 50, ok=(idx % 5 != 0))

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(worker, range(200)))

    snap = collector.snapshot()
    assert snap["requests"] == 200
    assert snap["errors"] == 40
    assert snap["error_rate"] == 0.2
    assert sum(v["requests"] for v in snap["per_tool"].values()) == 200
