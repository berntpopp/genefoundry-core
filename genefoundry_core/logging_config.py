"""Structured logging configuration strictly targeting ``sys.stderr``.

Every handler writes to ``sys.stderr`` (never ``sys.stdout``) so stdio MCP
JSON-RPC framing is never corrupted. Built-in processors redact sensitive keys
and literal secret values, and third-party logger silencing omits dead logger
names (no ``httpx2`` / ``httpcore2``).
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal, cast

import structlog

if TYPE_CHECKING:
    from structlog.typing import EventDict, FilteringBoundLogger, Processor, WrappedLogger

REDACTED = "[REDACTED]"

DEFAULT_REDACT_KEYS: frozenset[str] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "client_secret",
        "cookie",
        "credential",
        "credentials",
        "passwd",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "secret_key",
        "set-cookie",
        "token",
        "x-api-key",
        "x_api_key",
    }
)

_INLINE_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1" + REDACTED),
    (
        re.compile(r"(?i)([?&](?:api_key|apikey|token|access_token|secret|key)=)[^&\s\"']+"),
        r"\1" + REDACTED,
    ),
)

__all__ = [
    "DEFAULT_REDACT_KEYS",
    "REDACTED",
    "SecretRedactingFilter",
    "configure_logging",
    "configure_stdlib_logging",
    "configure_structlog",
    "get_logger",
    "make_redacting_processor",
    "make_static_fields_processor",
    "scrub_text",
]


def _resolve_secrets(
    secrets: Sequence[str] | Callable[[], Sequence[str]] | None,
) -> tuple[str, ...]:
    if secrets is None:
        return ()
    values = secrets() if callable(secrets) else secrets
    return tuple(s for s in values if isinstance(s, str) and s)


def scrub_text(text: str, secrets: Sequence[str] = ()) -> str:
    """Scrub literal secrets and inline bearer/query-param tokens from a string."""
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, REDACTED)
    for pattern, repl in _INLINE_SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _scrub_value(value: Any, redact_keys: frozenset[str], secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return scrub_text(value, secrets)
    if isinstance(value, Mapping):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in redact_keys and v is not None:
                cleaned[k] = REDACTED
            else:
                cleaned[k] = _scrub_value(v, redact_keys, secrets)
        return cleaned
    if isinstance(value, list):
        return [_scrub_value(item, redact_keys, secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_value(item, redact_keys, secrets) for item in value)
    return value


def make_static_fields_processor(service: str, version: str) -> Processor:
    """Return a structlog processor attaching ``service`` and ``version`` fields."""

    def _add_static_fields(
        _logger: WrappedLogger, _method_name: str, event_dict: EventDict
    ) -> EventDict:
        event_dict.setdefault("service", service)
        event_dict.setdefault("version", version)
        return event_dict

    return _add_static_fields


def make_redacting_processor(
    *,
    redact_keys: Iterable[str] | None = None,
    secrets: Sequence[str] | Callable[[], Sequence[str]] | None = None,
) -> Processor:
    """Return a structlog processor that redacts sensitive keys and literal secrets."""
    keys = (
        DEFAULT_REDACT_KEYS
        if redact_keys is None
        else frozenset(k.lower() for k in redact_keys) | DEFAULT_REDACT_KEYS
    )

    def _redact(_logger: WrappedLogger, _method_name: str, event_dict: EventDict) -> EventDict:
        active_secrets = _resolve_secrets(secrets)
        for key in list(event_dict):
            if key.lower() in keys and event_dict[key] is not None:
                event_dict[key] = REDACTED
            else:
                event_dict[key] = _scrub_value(event_dict[key], keys, active_secrets)
        return event_dict

    return _redact


_TRACEBACK_FORMATTER = logging.Formatter()


class SecretRedactingFilter(logging.Filter):
    """Stdlib logging filter scrubbing literal/inline secrets before emission."""

    def __init__(
        self,
        secrets: Sequence[str] | Callable[[], Sequence[str]] | None = None,
    ) -> None:
        super().__init__()
        self._secrets = secrets

    def filter(self, record: logging.LogRecord) -> bool:
        active_secrets = _resolve_secrets(self._secrets)
        rendered = record.getMessage()
        scrubbed = scrub_text(rendered, active_secrets)
        if scrubbed != rendered:
            record.msg = scrubbed
            record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = _TRACEBACK_FORMATTER.formatException(record.exc_info)
        if record.exc_text:
            # ``Formatter.format`` reuses a cached ``exc_text`` instead of re-rendering.
            record.exc_text = scrub_text(record.exc_text, active_secrets)
        return True


def _level_value(level: str | int) -> int:
    if isinstance(level, int):
        return level
    value = logging.getLevelNamesMapping().get(level.upper())
    if value is None:
        raise ValueError(f"Unknown log level: {level!r}")
    return value


def configure_stdlib_logging(
    *,
    level: str | int = "INFO",
    extra_levels: Mapping[str, str | int] | None = None,
    secrets: Sequence[str] | Callable[[], Sequence[str]] | None = None,
) -> logging.StreamHandler[Any]:
    """Route stdlib root logging strictly to ``sys.stderr`` and tame noisy loggers."""
    numeric_level = _level_value(level)
    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)
    for existing in root_logger.handlers[:]:
        root_logger.removeHandler(existing)

    handler: logging.StreamHandler[Any] = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.setLevel(numeric_level)
    handler.addFilter(SecretRedactingFilter(secrets))
    root_logger.addHandler(handler)

    is_debug = numeric_level <= logging.DEBUG
    third_party_levels: dict[str, str | int] = {
        "httpx": "WARNING",
        "httpcore": "WARNING",
        "uvicorn.access": "INFO" if is_debug else "WARNING",
        "uvicorn.error": "INFO",
        "fastmcp": "INFO" if is_debug else "WARNING",
        "mcp": "INFO" if is_debug else "WARNING",
    }
    if extra_levels:
        third_party_levels.update(extra_levels)
    for name, logger_level in third_party_levels.items():
        logging.getLogger(name).setLevel(_level_value(logger_level))
    return handler


def configure_structlog(
    *,
    service: str,
    version: str = "0.0.0",
    log_format: Literal["json", "console"] = "json",
    level: str | int = "INFO",
    redact_keys: Iterable[str] | None = None,
    secrets: Sequence[str] | Callable[[], Sequence[str]] | None = None,
    extra_processors: Sequence[Processor] = (),
) -> None:
    """Configure structlog over stdlib logging with secret redaction on ``sys.stderr``."""
    numeric_level = _level_value(level)
    # Tracebacks render before redaction (so their text is scrubbed) and never include
    # frame locals, which can hold credentials or arbitrarily large payloads.
    render_exception: Processor = (
        structlog.processors.ExceptionRenderer(
            structlog.tracebacks.ExceptionDictTransformer(show_locals=False)
        )
        if log_format == "json"
        else structlog.processors.format_exc_info
    )
    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        make_static_fields_processor(service, version),
        *extra_processors,
        render_exception,
        make_redacting_processor(redact_keys=redact_keys, secrets=secrets),
    ]

    if log_format == "json":
        processors: list[Processor] = [
            *shared_processors,
            structlog.processors.JSONRenderer(),
        ]
    else:
        colors = numeric_level <= logging.DEBUG
        processors = [*shared_processors, structlog.dev.ConsoleRenderer(colors=colors)]

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.stdlib.BoundLogger,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=False,
    )


def configure_logging(
    *,
    service: str,
    version: str = "0.0.0",
    level: str | int = "INFO",
    log_format: Literal["json", "console"] = "json",
    logger_name: str | None = None,
    redact_keys: Iterable[str] | None = None,
    secrets: Sequence[str] | Callable[[], Sequence[str]] | None = None,
    extra_levels: Mapping[str, str | int] | None = None,
    extra_processors: Sequence[Processor] = (),
) -> FilteringBoundLogger:
    """Configure stdlib + structlog on ``sys.stderr`` and return a bound logger."""
    configure_stdlib_logging(level=level, extra_levels=extra_levels, secrets=secrets)
    configure_structlog(
        service=service,
        version=version,
        log_format=log_format,
        level=level,
        redact_keys=redact_keys,
        secrets=secrets,
        extra_processors=extra_processors,
    )
    target = logger_name or service.replace("-", "_")
    return cast("FilteringBoundLogger", structlog.get_logger(target))


def get_logger(name: str) -> FilteringBoundLogger:
    """Return a structlog logger for ``name``."""
    return cast("FilteringBoundLogger", structlog.get_logger(name))
