"""Owner notifications: an event row always, plus an optional webhook."""
from __future__ import annotations

import asyncio
import logging

import httpx

from .state import runtime

log = logging.getLogger("broker.notify")


async def send(client: httpx.AsyncClient, payload: dict) -> None:
    url = runtime.webhook_url
    if not url:
        return
    try:
        await client.post(url, json=payload, timeout=10.0)
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        log.warning("webhook failed: %s", exc)


def fire(client: httpx.AsyncClient, payload: dict) -> None:
    if runtime.webhook_url:
        task = asyncio.create_task(send(client, payload))
        _pending.add(task)
        task.add_done_callback(_pending.discard)


_pending: set[asyncio.Task] = set()
