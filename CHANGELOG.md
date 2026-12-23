# Changelog

All notable changes to `genefoundry-core` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-23

### Added

- `wheels/`: the released wheel is committed so consumers can pin
  `https://raw.githubusercontent.com/berntpopp/genefoundry-core/v<version>/wheels/<wheel>`. GitHub
  release-asset URLs redirect to a presigned URL that answers `HEAD` with `401`, which made every
  Dependabot `uv` job (security updates included) fail in repositories that depend on this package.

### Fixed

- `url_guard.read_capped_response`: following a guarded redirect no longer re-applies `params` (which
  replaced the query of the `Location` URL), and drops `Authorization`, `Cookie`, `auth` and
  `cookies` when the redirect crosses origins.
- `url_guard.validate_url`: an unparseable URL raises the policy error instead of `httpx.InvalidURL`.
- `logging_config`: tracebacks are rendered before redaction and without frame locals, and the stdlib
  filter also scrubs non-string messages and tracebacks. Secrets could previously reach the logs.

## [0.2.0] - 2026-12-03

### Added

- `sqlite_pool`: optional `mmap_size_bytes` PRAGMA support (`DEFAULT_MMAP_SIZE_BYTES = 67_108_864`) on `ReadOnlySqlitePool` and `finalize_readonly_db(conn)` build-time finalizer (`ANALYZE` + `PRAGMA optimize`).
- `http_security`: pure-ASGI `DataVersionHeaderMiddleware` and `add_data_version_header()` emitting sanitized `X-GF-Data-Version` response headers for router cache invalidation.

## [0.1.0] - 2026-12-03

### Added

- Initial flat Python 3.14 SDK package (`genefoundry_core`) with single-sourced `__version__` via `importlib.metadata`.
- `sqlite_pool`: bounded read-only SQLite connection pool (`ReadOnlySqlitePool`) with URI encoding, read-only PRAGMA guards, and `sqlite3` re-export.
- `runtime_data_identity`: canonical `manifest-v1` (`data-identity-manifest.json`) and `immutable-v1` (`identity.json`) identity writers and verifiers.
- `untrusted_content`: Response-Envelope v1.1 fencing (`UntrustedText`), C0/C1/ZWSP/bidi sanitization, per-object/count/total/depth ceilings, `UntrustedTextLimitError`, and `bound_rows` / `bound_untrusted_rows`.
- `http_security`: `HostOriginGuardMiddleware`, `add_host_origin_guard`, `create_mcp_http_app`, and `create_unified_app` enforcing strict `OPTIONS /mcp` foreign-Origin `403`.
- `envelope`: Response-Envelope v1.2/v1.3 shared invariants (`request_id`, `elapsed_ms`, `clamp_error_code`, `canon_error_code`, `classify_core_exception` mapping `UntrustedTextLimitError -> invalid_input`, `classify_evidence_state`).
- `logging_config`: strict `sys.stderr` structlog + stdlib logging with key and literal secret redaction.
- `metrics`: standardized thread-safe in-process MCP metrics (`MetricsCollector`, `record`, `snapshot`, `reset`).
- `url_guard`: outbound HTTPS origin allowlist, `max_redirects` guard, byte-capped streaming, and `Retry-After` helpers.
