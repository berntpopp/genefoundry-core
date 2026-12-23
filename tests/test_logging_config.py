"""Tests for genefoundry_core.logging_config."""

from __future__ import annotations

import inspect
import json
import logging
import sys
from typing import Literal

import pytest

from genefoundry_core import logging_config
from genefoundry_core.logging_config import (
    REDACTED,
    configure_logging,
    configure_stdlib_logging,
    get_logger,
    scrub_text,
)


def test_strictly_routes_to_stderr_and_writes_zero_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(
        service="demo-link",
        version="1.2.3",
        level="INFO",
        log_format="json",
    )

    root = logging.getLogger()
    assert len(root.handlers) == 1
    handler = root.handlers[0]
    assert isinstance(handler, logging.StreamHandler)
    assert handler.stream is sys.stderr

    logger.info("hello_world", count=3)
    captured = capsys.readouterr()
    assert captured.out == ""
    payload = json.loads(captured.err.strip())
    assert payload["event"] == "hello_world"
    assert payload["service"] == "demo-link"
    assert payload["version"] == "1.2.3"
    assert payload["count"] == 3


def test_zero_dead_httpx2_or_httpcore2_silencers() -> None:
    source = inspect.getsource(logging_config)
    assert '"httpx2"' not in source
    assert "'httpx2'" not in source
    assert '"httpcore2"' not in source
    assert "'httpcore2'" not in source

    configure_stdlib_logging(level="INFO")
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING


def test_redacts_sensitive_keys_inline_tokens_and_literal_secrets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_val = "s3cr3t-ncbi-token-98765"  # noqa: S105
    logger = configure_logging(
        service="pubtator-link",
        version="0.5.0",
        level="INFO",
        log_format="json",
        redact_keys=["custom_secret"],
        secrets=lambda: [secret_val],
    )

    logger.info(
        "upstream_call",
        api_key="raw-api-key",
        custom_secret="hidden-custom",  # noqa: S106
        headers={"Authorization": "Bearer abcdefgh12345678", "Accept": "application/json"},
        url=f"https://api.example/v1?api_key={secret_val}&gene=BRCA1",
        note=f"leaked {secret_val} in prose",
    )

    # Also test stdlib logging path directly
    logging.getLogger("demo.stdlib").warning(
        "Stdlib error with %s and Bearer supersecrettoken1234", secret_val
    )

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(lines) == 2

    structured = json.loads(lines[0])
    assert structured["api_key"] == REDACTED
    assert structured["custom_secret"] == REDACTED
    assert structured["headers"]["Authorization"] == REDACTED
    assert structured["headers"]["Accept"] == "application/json"
    assert secret_val not in lines[0]
    assert "raw-api-key" not in lines[0]
    assert "hidden-custom" not in lines[0]
    assert "abcdefgh12345678" not in lines[0]
    assert "gene=BRCA1" in structured["url"]

    assert secret_val not in lines[1]
    assert "supersecrettoken1234" not in lines[1]
    assert REDACTED in lines[1]


def test_console_format_and_get_logger(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging(service="mondo-link", version="0.1.0", level="DEBUG", log_format="console")
    log = get_logger("mondo_link.sub")
    log.debug("boot_ok", token="do-not-print")  # noqa: S106
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "boot_ok" in captured.err
    assert "do-not-print" not in captured.err


def test_scrub_text_and_invalid_level() -> None:
    cleaned = scrub_text("GET /x?api_key=abc123&q=1 Bearer mytoken123456", secrets=["xyz"])
    assert "abc123" not in cleaned
    assert "mytoken123456" not in cleaned
    assert "q=1" in cleaned

    with pytest.raises(ValueError, match="Unknown log level"):
        configure_stdlib_logging(level="NOT_A_LEVEL")


@pytest.mark.parametrize("log_format", ["json", "console"])
def test_exception_tracebacks_are_redacted_and_omit_locals(
    capsys: pytest.CaptureFixture[str], log_format: Literal["json", "console"]
) -> None:
    secret = "literal-" + "credential"
    logger = configure_logging(service="svc", log_format=log_format, secrets=[secret])
    hidden = "".join(["only-in-", "a-local"])
    try:
        raise ValueError(f"boom {secret} {len(hidden)}")
    except ValueError:
        logger.exception("failed")
    err = capsys.readouterr().err
    assert "ValueError" in err
    assert secret not in err
    assert "only-in-a-local" not in err


def test_stdlib_filter_redacts_exception_messages_and_tracebacks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "literal-" + "credential"
    configure_stdlib_logging(secrets=[secret])
    log = logging.getLogger("x")
    try:
        raise ValueError(f"boom {secret}")
    except ValueError as exc:
        log.error(exc)
        log.exception("failed")
    err = capsys.readouterr().err
    assert err.count("ValueError") >= 1
    assert secret not in err
