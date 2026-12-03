"""Shared strict Host and Origin protection for FastAPI/Starlette + FastMCP 4.x."""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any, Literal

from fastmcp.server.http import HostOriginGuardMiddleware as _FastMCPHostOriginGuardMiddleware
from starlette.datastructures import Headers
from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send

HostOriginMode = Literal["strict", "auto"]

__all__ = [
    "HostOriginGuardMiddleware",
    "HostOriginMode",
    "add_host_origin_guard",
    "create_mcp_http_app",
    "create_unified_app",
]


class HostOriginGuardMiddleware(_FastMCPHostOriginGuardMiddleware):
    """Strict Host and Origin guard defaulting to ``mode="strict"``.

    Subclasses FastMCP's :class:`HostOriginGuardMiddleware` so it remains
    drop-in compatible while defaulting to ``mode="strict"`` and rejecting
    present-but-empty ``Origin`` headers with ``403`` (including on
    ``OPTIONS /mcp`` preflights, without emitting CORS headers).
    """

    def __init__(
        self,
        app: ASGIApp,
        allowed_hosts: Sequence[str] | None = None,
        allowed_origins: Sequence[str] | None = None,
        mode: HostOriginMode = "strict",
    ) -> None:
        super().__init__(
            app,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            mode=mode,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            if origin is not None and not origin.strip():
                response = Response("Forbidden Origin", status_code=403)
                await response(scope, receive, send)
                return
        await super().__call__(scope, receive, send)


def add_host_origin_guard(
    app: Any,
    *,
    allowed_hosts: Sequence[str],
    allowed_origins: Sequence[str],
    mode: HostOriginMode = "strict",
) -> None:
    """Attach the strict Host/Origin guard outermost on a FastAPI/Starlette app."""
    app.add_middleware(
        HostOriginGuardMiddleware,
        allowed_hosts=list(allowed_hosts),
        allowed_origins=list(allowed_origins),
        mode=mode,
    )


def create_mcp_http_app(
    mcp: Any,
    *,
    path: str = "/mcp",
    allowed_hosts: Sequence[str],
    allowed_origins: Sequence[str],
    stateless_http: bool = True,
    json_response: bool = True,
    **kwargs: Any,
) -> Any:
    """Build a Streamable-HTTP FastMCP app with matching Host/Origin protection."""
    return mcp.http_app(
        path=path,
        stateless_http=stateless_http,
        json_response=json_response,
        host_origin_protection=True,
        allowed_hosts=list(allowed_hosts),
        allowed_origins=list(allowed_origins),
        **kwargs,
    )


def create_unified_app(
    fastapi_app: Any,
    mcp: Any,
    *,
    mcp_path: str = "/mcp",
    allowed_hosts: Sequence[str],
    allowed_origins: Sequence[str],
    mode: HostOriginMode = "strict",
    stateless_http: bool = True,
    json_response: bool = True,
    mount_path: str = "/",
    **mcp_kwargs: Any,
) -> Any:
    """Attach outer strict Host/Origin guard, compose lifespans, and mount ``mcp``.

    Adding :class:`HostOriginGuardMiddleware` after the host app is constructed
    ensures it sits outermost (ahead of any inner CORS middleware), so foreign
    ``Origin`` requests — including ``OPTIONS /mcp`` preflights — are refused
    with ``403`` and no ``Access-Control-Allow-Origin`` header.
    """
    add_host_origin_guard(
        fastapi_app,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        mode=mode,
    )
    mcp_asgi = create_mcp_http_app(
        mcp,
        path=mcp_path,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        stateless_http=stateless_http,
        json_response=json_response,
        **mcp_kwargs,
    )

    original_lifespan = fastapi_app.router.lifespan_context
    mcp_lifespan = getattr(mcp_asgi, "lifespan", None) or mcp_asgi.router.lifespan_context

    @asynccontextmanager
    async def combined_lifespan(app: Any) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(original_lifespan(app))
            await stack.enter_async_context(mcp_lifespan(mcp_asgi))
            yield

    fastapi_app.router.lifespan_context = combined_lifespan
    fastapi_app.mount(mount_path, mcp_asgi)
    return fastapi_app
