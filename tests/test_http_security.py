"""Tests for genefoundry_core.http_security."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest
from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from genefoundry_core.http_security import HostOriginGuardMiddleware, create_unified_app

_INIT_PAYLOAD = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "test-client", "version": "1.0.0"},
    },
}


def _build_unified_app(
    lifespan_events: list[str],
    *,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
) -> Starlette:
    @asynccontextmanager
    async def host_lifespan(_app: Starlette) -> AsyncIterator[None]:
        lifespan_events.append("host:enter")
        try:
            yield
        finally:
            lifespan_events.append("host:exit")

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "healthy"})

    host_app = Starlette(routes=[Route("/health", health)], lifespan=host_lifespan)
    # Intentionally add permissive inner CORS to prove outer HostOriginGuardMiddleware wins.
    host_app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    mcp = FastMCP("test-service", version="0.1.0")

    @mcp.tool()
    def ping() -> dict[str, bool]:
        return {"ok": True}

    return create_unified_app(
        host_app,
        mcp,
        mcp_path="/mcp",
        allowed_hosts=allowed_hosts if allowed_hosts is not None else ["testserver", "localhost"],
        allowed_origins=allowed_origins
        if allowed_origins is not None
        else ["https://trusted.example"],
    )


async def test_options_mcp_foreign_origin_returns_403_without_acao() -> None:
    events: list[str] = []
    app = _build_unified_app(events)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert resp.status_code == 403
            assert "access-control-allow-origin" not in resp.headers

            # Present-but-blank Origin header is also rejected with 403
            blank = await client.options(
                "/mcp",
                headers={
                    "Origin": "   ",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert blank.status_code == 403
            assert "access-control-allow-origin" not in blank.headers

    assert events == ["host:enter", "host:exit"]


async def test_post_mcp_host_and_origin_enforcement() -> None:
    events: list[str] = []
    app = _build_unified_app(events)
    mcp_headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Disallowed Host -> 421 Misdirected Request
            bad_host = await client.post(
                "/mcp",
                json=_INIT_PAYLOAD,
                headers={**mcp_headers, "Host": "evil.example"},
            )
            assert bad_host.status_code == 421

            # Foreign Origin on POST /mcp -> 403
            bad_origin = await client.post(
                "/mcp",
                json=_INIT_PAYLOAD,
                headers={**mcp_headers, "Origin": "https://evil.example"},
            )
            assert bad_origin.status_code == 403

            # Allowed Host + allowed Origin -> 200
            good_origin = await client.post(
                "/mcp",
                json=_INIT_PAYLOAD,
                headers={**mcp_headers, "Origin": "https://trusted.example"},
            )
            assert good_origin.status_code == 200
            body = good_origin.json()
            assert body["result"]["serverInfo"]["name"] == "test-service"

            # Host route /health remains reachable with allowed Host
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "healthy"}


def test_middleware_defaults_to_strict_mode() -> None:
    async def dummy_app(scope: object, receive: object, send: object) -> None:
        return None

    mw = HostOriginGuardMiddleware(
        dummy_app,  # type: ignore[arg-type]
        allowed_hosts=["localhost"],
        allowed_origins=[],
    )
    assert mw.mode == "strict"


@pytest.mark.asyncio
async def test_allowed_origin_preflight_passes_guard() -> None:
    events: list[str] = []
    app = _build_unified_app(events)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://trusted.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert resp.status_code != 403


@pytest.mark.asyncio
async def test_data_version_header_middleware_emits_and_updates_safely() -> None:
    from genefoundry_core.http_security import DATA_VERSION_HEADER, add_data_version_header

    state: dict[str, str | None] = {"ver": "db-2026-12-01"}

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/health", health)])
    add_data_version_header(app, lambda: state["ver"])

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r1 = await client.get("/health")
        assert r1.headers.get(DATA_VERSION_HEADER.lower()) == "db-2026-12-01"

        state["ver"] = "db-2026-12-03"
        r2 = await client.get("/health")
        assert r2.headers.get(DATA_VERSION_HEADER.lower()) == "db-2026-12-03"

        # CRLF / non-ASCII / None values are silently suppressed, never crashing responses.
        state["ver"] = "bad\r\nheader"
        r3 = await client.get("/health")
        assert DATA_VERSION_HEADER.lower() not in r3.headers

        state["ver"] = None
        r4 = await client.get("/health")
        assert DATA_VERSION_HEADER.lower() not in r4.headers
