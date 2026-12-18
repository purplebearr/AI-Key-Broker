"""Shared upstream HTTP client with connection pooling and HTTP/2."""
from __future__ import annotations

import httpx

from .config import settings

_client: httpx.AsyncClient | None = None


def init_client() -> httpx.AsyncClient:
    global _client
    _client = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.upstream_timeout, connect=10.0),
        limits=httpx.Limits(max_connections=200, max_keepalive_connections=50, keepalive_expiry=60.0),
        http2=True,
        follow_redirects=False,
    )
    return _client


def upstream_client() -> httpx.AsyncClient:
    if _client is None:
        raise RuntimeError("HTTP client not initialised")
    return _client


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None
