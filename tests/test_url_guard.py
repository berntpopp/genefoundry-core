"""Tests for genefoundry_core.url_guard."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from genefoundry_core.url_guard import (
    DisallowedURLError,
    ResponseTooLargeError,
    TooManyRedirectsError,
    UrlGuardError,
    build_origin_allowlist,
    create_guarded_async_client,
    extract_retry_after_headers,
    make_sync_url_guard,
    make_url_guard,
    parse_retry_after,
    read_capped_response,
    validate_url,
)


def test_build_origin_allowlist_and_validate_url() -> None:
    origins = build_origin_allowlist(
        "https://API.Example.org/v1/items",
        "https://custom.example.org:8443/api",
        "not-a-url",
    )
    assert origins == frozenset({("api.example.org", 443), ("custom.example.org", 8443)})

    validate_url("https://api.example.org/other", origins)
    validate_url("https://custom.example.org:8443/x", origins)

    # Non-HTTPS rejected
    with pytest.raises(DisallowedURLError):
        validate_url("http://api.example.org/other", origins)
    # Non-allowlisted host rejected
    with pytest.raises(DisallowedURLError):
        validate_url("https://evil.example.org/other", origins)
    # Mismatched port rejected
    with pytest.raises(DisallowedURLError):
        validate_url("https://api.example.org:8443/other", origins)
    # Userinfo rejected (including empty ":@")
    for bad in (
        "https://user:pass@api.example.org/x",
        "https://user@api.example.org/x",
        "https://:@api.example.org/x",
    ):
        with pytest.raises(DisallowedURLError):
            validate_url(bad, origins)

    # Policy errors are non-retryable and NOT httpx.TransportError subclasses
    err = DisallowedURLError()
    assert isinstance(err, UrlGuardError)
    assert not isinstance(err, httpx.TransportError)
    assert err.retryable is False


def test_sync_url_guard_hook() -> None:
    origins = build_origin_allowlist("https://allowed.example")
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    with httpx.Client(
        transport=transport,
        event_hooks={"request": [make_sync_url_guard(origins)]},
    ) as client:
        assert client.get("https://allowed.example/data").status_code == 200
        with pytest.raises(DisallowedURLError):
            client.get("https://evil.example/data")


async def test_redirect_to_foreign_host_and_max_redirects_blocked() -> None:
    origins = build_origin_allowlist("https://allowed.example")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/to-evil":
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        if request.url.path.startswith("/hop/"):
            n = int(request.url.path.split("/")[-1])
            if n > 0:
                return httpx.Response(302, headers={"Location": f"/hop/{n - 1}"})
            return httpx.Response(200, content=b"done")
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with create_guarded_async_client(
        allowed_origins=origins,
        max_redirects=2,
        transport=transport,
    ) as client:
        # Foreign redirect blocked by hook before leaving allowlist
        with pytest.raises(DisallowedURLError):
            await read_capped_response(
                client, "GET", "https://allowed.example/to-evil", max_bytes=1024
            )

        # Within max_redirects (2 hops) succeeds
        ok = await read_capped_response(
            client, "GET", "https://allowed.example/hop/2", max_bytes=1024
        )
        assert ok.status_code == 200
        assert ok.content == b"done"

        # Exceeding max_redirects (3 hops > 2) raises TooManyRedirectsError
        with pytest.raises(TooManyRedirectsError):
            await read_capped_response(
                client, "GET", "https://allowed.example/hop/3", max_bytes=1024
            )


async def test_read_capped_response_explicit_allowed_origins_redirects() -> None:
    origins = build_origin_allowlist("https://allowed.example")
    seen_methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_methods.append(request.method)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/final"})
        if request.url.path == "/loop":
            return httpx.Response(302, headers={"Location": "/loop"})
        if request.url.path == "/escape":
            return httpx.Response(302, headers={"Location": "https://other.example/x"})
        return httpx.Response(200, content=b"final-body")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        resp = await read_capped_response(
            client,
            "POST",
            "https://allowed.example/start",
            max_bytes=1024,
            allowed_origins=origins,
            max_redirects=3,
            json={"k": "v"},
        )
        assert resp.status_code == 200
        assert resp.content == b"final-body"
        assert seen_methods == ["POST", "GET"]

        with pytest.raises(TooManyRedirectsError):
            await read_capped_response(
                client,
                "GET",
                "https://allowed.example/loop",
                max_bytes=1024,
                allowed_origins=origins,
                max_redirects=2,
            )

        with pytest.raises(DisallowedURLError):
            await read_capped_response(
                client,
                "GET",
                "https://allowed.example/escape",
                max_bytes=1024,
                allowed_origins=origins,
                max_redirects=2,
            )


async def test_read_capped_response_byte_cap_and_retry_after_preservation() -> None:
    origins = build_origin_allowlist("https://allowed.example")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/limited":
            return httpx.Response(
                429,
                content=b'{"error":"slow down"}',
                headers={
                    "Retry-After": "42",
                    "X-Other": "drop-me",
                    "Content-Encoding": "identity",
                },
            )
        return httpx.Response(200, content=b"x" * 200)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(
        transport=transport,
        event_hooks={"request": [make_url_guard(origins)]},
    ) as client:
        resp = await read_capped_response(
            client, "GET", "https://allowed.example/limited", max_bytes=1024
        )
        assert resp.status_code == 429
        assert resp.headers.get("retry-after") == "42"
        assert "x-other" not in resp.headers
        assert "content-encoding" not in resp.headers

        with pytest.raises(ResponseTooLargeError):
            await read_capped_response(client, "GET", "https://allowed.example/big", max_bytes=100)


def test_retry_after_helpers() -> None:
    assert extract_retry_after_headers({"Retry-After": "15", "X-Foo": "bar"}) == {
        "Retry-After": "15"
    }
    assert parse_retry_after("12") == 12.0
    assert parse_retry_after("999", max_seconds=60.0) == 60.0
    assert parse_retry_after("-5") == 0.0
    assert parse_retry_after("") is None
    assert parse_retry_after(None) is None
    assert parse_retry_after("not-a-date") is None

    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after("Thu, 03 Dec 2026 12:00:30 GMT", now=now) == 30.0
    assert parse_retry_after("Thu, 03 Dec 2026 11:59:00 GMT", now=now) == 0.0


async def test_redirect_keeps_location_query_and_drops_cross_origin_credentials() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(302, headers={"location": "https://cdn.example.org/f?sig=abc"})
        return httpx.Response(200, content=b"ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        response = await read_capped_response(
            client,
            "GET",
            "https://api.example.org/f",
            max_bytes=100,
            allowed_origins=build_origin_allowlist(
                "https://api.example.org", "https://cdn.example.org"
            ),
            params={"page": "1"},
            headers={"Authorization": "Bearer s3cret", "Cookie": "a=b", "Accept": "text/plain"},
            auth=("user", "pw"),
        )

    assert response.content == b"ok"
    assert seen[0].url.query == b"page=1"
    assert seen[1].url.query == b"sig=abc"
    assert "authorization" not in seen[1].headers
    assert "cookie" not in seen[1].headers
    assert seen[1].headers["accept"] == "text/plain"


async def test_same_origin_redirect_keeps_credentials() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(307, headers={"location": "/g"})
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await read_capped_response(
            client,
            "GET",
            "https://api.example.org/f",
            max_bytes=100,
            allowed_origins=build_origin_allowlist("https://api.example.org"),
            headers={"Authorization": "Bearer s3cret"},
        )
    assert seen[1].headers["authorization"] == "Bearer s3cret"


def test_unparseable_url_is_a_policy_error() -> None:
    with pytest.raises(DisallowedURLError):
        validate_url("https://exa mple.org:99999/", build_origin_allowlist("https://a.org"))
