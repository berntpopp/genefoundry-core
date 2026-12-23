# genefoundry-core

Minimal, flat, Python 3.14 shared SDK primitives for the GeneFoundry `*-link` MCP fleet.

`genefoundry-core` extracts the high-similarity, security- and contract-critical primitives
shared across the GeneFoundry fleet while intentionally keeping top-level imports empty so
stdlib-only submodules (`sqlite_pool`, `runtime_data_identity`, `envelope`, `metrics`) never
pull in Pydantic, FastMCP, structlog, or httpx.

## Modules

| Module | Purpose | Runtime dependencies |
| --- | --- | --- |
| `genefoundry_core.sqlite_pool` | Bounded read-only SQLite connection pool with percent-encoded file URIs and read-only PRAGMA guards | stdlib |
| `genefoundry_core.runtime_data_identity` | Canonical `manifest-v1` (`data-identity-manifest.json`) and `immutable-v1` (`identity.json`) verification & atomic writing | stdlib |
| `genefoundry_core.untrusted_content` | Response-Envelope v1.1 prose fencing, Unicode NFC + C0/C1/ZWSP/bidi sanitization, nesting/count/byte ceilings, and row bounding | `pydantic` |
| `genefoundry_core.http_security` | Strict `HostOriginGuardMiddleware` (`OPTIONS /mcp` foreign-Origin `403`), `create_mcp_http_app`, and `create_unified_app` | `fastmcp` |
| `genefoundry_core.envelope` | Response-Envelope v1.2/v1.3 shared invariants (`request_id`, `elapsed_ms`, `clamp_error_code`, `canon_error_code`, `UntrustedTextLimitError`, `classify_evidence_state`) | stdlib (`fastmcp` lazy) |
| `genefoundry_core.logging_config` | Strict `sys.stderr` structlog + stdlib logging with key/secret redaction and zero dead `httpx2` silencers | `structlog` |
| `genefoundry_core.metrics` | Thread-safe in-process MCP tool metrics with bounded latency window and percentile snapshots | stdlib |
| `genefoundry_core.url_guard` | Outbound HTTPS origin allowlist, `max_redirects` guard, byte-capped streaming, and `Retry-After` preservation/parsing | `httpx` |

## Packaging invariant

The package uses a **flat layout** (`genefoundry_core/*.py`) with no `data/` subpackage so built
wheels contain **0 paths denied** by GeneFoundry's OCI `content_detection.denied_by_name()` gate.

## Installing

Pin the committed wheel by its merge commit; `uv.lock` records its SHA-256:

```toml
[tool.uv.sources]
genefoundry-core = { url = "https://raw.githubusercontent.com/berntpopp/genefoundry-core/589c61580e00693ee30fa4db22d5f4625de86009/wheels/genefoundry_core-0.2.1-py3-none-any.whl" }
```

Do not use the GitHub release-asset URL: Dependabot cannot resolve it (its `HEAD` request gets a `401`).

To release: bump `pyproject.toml`, run `uv lock`, `uv build --wheel -o wheels`, and commit the wheel
together with the bump. Never replace the wheel of a version that is already tagged.

## Development

```bash
uv sync --group dev
make ci-local
```

## Disclaimer

Research use only. Not clinical decision support.
