"""Outbound HTTPS host-allowlist, redirect guard, byte cap, and Retry-After helpers.

All policy errors (:class:`DisallowedURLError`, :class:`TooManyRedirectsError`,
:class:`ResponseTooLargeError`) are deliberately non-retryable and do NOT
subclass ``httpx.TransportError`` or ``httpx.TimeoutException`` so caller retry
loops never retry policy violations.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

MAX_REDIRECTS = 5
HTTP_POLICY_ERROR = "Outbound HTTP policy rejected the request."
Origin = tuple[str, int]
RequestHook = Callable[[httpx.Request], Awaitable[None]]
SyncRequestHook = Callable[[httpx.Request], None]

__all__ = [
    "HTTP_POLICY_ERROR",
    "MAX_REDIRECTS",
    "DisallowedURLError",
    "Origin",
    "RequestHook",
    "ResponseTooLargeError",
    "SyncRequestHook",
    "TooManyRedirectsError",
    "UrlGuardError",
    "build_origin_allowlist",
    "create_guarded_async_client",
    "extract_retry_after_headers",
    "make_sync_url_guard",
    "make_url_guard",
    "parse_retry_after",
    "read_capped_response",
    "validate_url",
]


class UrlGuardError(RuntimeError):
    """Base non-retryable outbound HTTP policy error."""

    retryable: bool = False
    recovery_action: str = "switch_tool"

    def __init__(self, message: str = HTTP_POLICY_ERROR) -> None:
        super().__init__(message)


class DisallowedURLError(UrlGuardError):
    """An outbound request or redirect hop targeted a non-allowlisted URL."""


class TooManyRedirectsError(UrlGuardError):
    """An outbound request exceeded ``max_redirects``."""


class ResponseTooLargeError(UrlGuardError):
    """An upstream response body exceeded the hard byte cap."""


def build_origin_allowlist(*base_urls: str) -> frozenset[Origin]:
    """Derive exact normalized ``(host, effective_port)`` origins from base URLs."""
    origins: set[Origin] = set()
    for url in base_urls:
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            continue
        try:
            port = parsed.port
        except ValueError:
            continue
        origins.add((host.lower(), 443 if port is None else port))
    return frozenset(origins)


def validate_url(
    url: str | httpx.URL,
    allowed_origins: frozenset[Origin],
    *,
    error_cls: type[Exception] = DisallowedURLError,
) -> None:
    """Validate that ``url`` is HTTPS, carries no userinfo, and targets an allowed origin."""
    try:
        parsed = url if isinstance(url, httpx.URL) else httpx.URL(url)
    except httpx.InvalidURL:
        raise error_cls(HTTP_POLICY_ERROR) from None
    if parsed.scheme != "https":
        raise error_cls(HTTP_POLICY_ERROR)
    # ``parsed.userinfo`` is raw bytes (b"" when absent), so empty ``:@`` is rejected too.
    if parsed.userinfo:
        raise error_cls(HTTP_POLICY_ERROR)
    try:
        port = parsed.port
    except ValueError:
        raise error_cls(HTTP_POLICY_ERROR) from None
    origin = ((parsed.host or "").lower(), 443 if port is None else port)
    if origin not in allowed_origins:
        raise error_cls(HTTP_POLICY_ERROR)


def make_url_guard(
    allowed_origins: frozenset[Origin],
    *,
    error_cls: type[Exception] = DisallowedURLError,
) -> RequestHook:
    """Build an async httpx request event-hook enforcing HTTPS + origin allowlist."""

    async def _guard(request: httpx.Request) -> None:
        validate_url(request.url, allowed_origins, error_cls=error_cls)

    return _guard


def make_sync_url_guard(
    allowed_origins: frozenset[Origin],
    *,
    error_cls: type[Exception] = DisallowedURLError,
) -> SyncRequestHook:
    """Build a sync httpx request event-hook enforcing HTTPS + origin allowlist."""

    def _guard(request: httpx.Request) -> None:
        validate_url(request.url, allowed_origins, error_cls=error_cls)

    return _guard


def create_guarded_async_client(
    *,
    allowed_origins: frozenset[Origin],
    max_redirects: int = MAX_REDIRECTS,
    error_cls: type[Exception] = DisallowedURLError,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Create an ``httpx.AsyncClient`` wired with origin-allowlist + redirect limits."""
    existing_hooks = dict(kwargs.pop("event_hooks", None) or {})
    request_hooks = list(existing_hooks.get("request", ()))
    request_hooks.insert(0, make_url_guard(allowed_origins, error_cls=error_cls))
    existing_hooks["request"] = request_hooks
    kwargs.setdefault("follow_redirects", True)
    return httpx.AsyncClient(
        max_redirects=max(0, max_redirects),
        event_hooks=existing_hooks,
        **kwargs,
    )


def extract_retry_after_headers(
    headers: Mapping[str, str] | httpx.Headers,
) -> dict[str, str]:
    """Extract only the ``Retry-After`` header (preserving backoff signals on 429/503)."""
    return {k: v for k, v in headers.items() if k.lower() == "retry-after"}


def parse_retry_after(
    value: str | None,
    *,
    max_seconds: float = 300.0,
    now: datetime | None = None,
) -> float | None:
    """Parse an HTTP ``Retry-After`` header (delta-seconds or HTTP-date) in seconds.

    Returns ``None`` when absent or malformed, and clamps valid values to
    ``[0.0, max_seconds]``.
    """
    if not value:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
    except ValueError:
        try:
            dt = parsedate_to_datetime(stripped)
        except TypeError, ValueError, IndexError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        ref = now if now is not None else datetime.now(UTC)
        seconds = (dt - ref).total_seconds()
    if seconds != seconds:  # NaN check
        return None
    return min(max(0.0, seconds), max_seconds)


async def read_capped_response(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    allowed_origins: frozenset[Origin] | None = None,
    max_redirects: int = MAX_REDIRECTS,
    error_cls: type[Exception] = DisallowedURLError,
    **kwargs: Any,
) -> httpx.Response:
    """Stream an HTTP request with hard byte cap, redirect guard, and ``Retry-After`` preservation.

    When ``allowed_origins`` is provided, every hop (initial URL and each redirect
    target) is validated against ``allowed_origins`` and capped at ``max_redirects``
    hops regardless of the client's ``follow_redirects`` setting. When omitted, the
    client's own request hooks and redirect policy apply, and ``httpx.TooManyRedirects``
    is normalized to :class:`TooManyRedirectsError`.
    """
    if allowed_origins is not None:
        return await _stream_with_guarded_redirects(
            client,
            method,
            url,
            max_bytes=max_bytes,
            allowed_origins=allowed_origins,
            max_redirects=max(0, max_redirects),
            error_cls=error_cls,
            **kwargs,
        )

    try:
        return await _stream_once(client, method, url, max_bytes=max_bytes, **kwargs)
    except httpx.TooManyRedirects as exc:
        raise TooManyRedirectsError(HTTP_POLICY_ERROR) from exc


def _same_origin(left: httpx.URL, right: httpx.URL) -> bool:
    return (left.host.lower(), left.port or 443) == (right.host.lower(), right.port or 443)


def _drop_credentials(call_kwargs: dict[str, Any]) -> None:
    """Remove per-request credentials before following a cross-origin redirect."""
    for key in ("auth", "cookies"):
        call_kwargs.pop(key, None)
    if call_kwargs.get("headers") is not None:
        headers = httpx.Headers(call_kwargs["headers"])
        for name in ("authorization", "cookie", "proxy-authorization"):
            headers.pop(name, None)
        call_kwargs["headers"] = headers


async def _stream_once(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    **kwargs: Any,
) -> httpx.Response:
    total = 0
    chunks: list[bytes] = []
    async with client.stream(method, url, **kwargs) as response:
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise ResponseTooLargeError(HTTP_POLICY_ERROR)
            chunks.append(chunk)
        status_code = response.status_code
        request = response.request
        keep = extract_retry_after_headers(response.headers)
    return httpx.Response(
        status_code=status_code,
        content=b"".join(chunks),
        request=request,
        headers=keep,
    )


async def _stream_with_guarded_redirects(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    allowed_origins: frozenset[Origin],
    max_redirects: int,
    error_cls: type[Exception],
    **kwargs: Any,
) -> httpx.Response:
    current_method = method.upper()
    current_url = url
    call_kwargs = dict(kwargs)
    call_kwargs["follow_redirects"] = False

    for hop in range(max_redirects + 1):
        validate_url(current_url, allowed_origins, error_cls=error_cls)
        async with client.stream(current_method, current_url, **call_kwargs) as response:
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    raise error_cls(HTTP_POLICY_ERROR)
                if hop >= max_redirects:
                    raise TooManyRedirectsError(HTTP_POLICY_ERROR)
                try:
                    next_url = urljoin(str(response.url), location)
                except ValueError:
                    raise error_cls(HTTP_POLICY_ERROR) from None
                validate_url(next_url, allowed_origins, error_cls=error_cls)
                # ``Location`` is complete: re-applying ``params`` would replace its query.
                call_kwargs.pop("params", None)
                if not _same_origin(response.url, httpx.URL(next_url)):
                    _drop_credentials(call_kwargs)
                if response.status_code in {301, 302, 303} and current_method not in {
                    "GET",
                    "HEAD",
                }:
                    current_method = "GET"
                    for body_key in ("content", "data", "json", "files"):
                        call_kwargs.pop(body_key, None)
                current_url = next_url
                continue

            total = 0
            chunks: list[bytes] = []
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ResponseTooLargeError(HTTP_POLICY_ERROR)
                chunks.append(chunk)
            return httpx.Response(
                status_code=response.status_code,
                content=b"".join(chunks),
                request=response.request,
                headers=extract_retry_after_headers(response.headers),
            )

    raise TooManyRedirectsError(HTTP_POLICY_ERROR)
