"""Background writer: flushes events, usage rollups and dirty key state in batches.

The request path only appends to in-memory queues, so persistence never sits in
front of a response.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections import defaultdict
from typing import Any

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .config import settings
from .db import BrokerKey, Event, SessionLocal, UsageHour
from .engine.registry import registry

log = logging.getLogger("broker.writer")

_events: list[dict[str, Any]] = []
_usage: dict[tuple[int, dt.datetime], dict[str, float]] = defaultdict(
    lambda: {"requests": 0, "blocked": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
)
_MAX_EVENTS = 20_000


def record_event(key_id: int | None, kind: str, code: str, message: str,
                 points: float = 0.0, detail: dict | None = None) -> None:
    if len(_events) >= _MAX_EVENTS:
        del _events[: _MAX_EVENTS // 2]
        log.warning("event queue full; dropped oldest half")
    _events.append({"key_id": key_id, "ts": dt.datetime.now(dt.timezone.utc), "kind": kind,
                    "code": code, "message": message[:1000], "points": points, "detail": detail or {}})


def record_usage(key_id: int, *, requests: int = 0, blocked: int = 0, input_tokens: int = 0,
                 output_tokens: int = 0, cost_usd: float = 0.0) -> None:
    now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    row = _usage[(key_id, now)]
    row["requests"] += requests
    row["blocked"] += blocked
    row["input_tokens"] += input_tokens
    row["output_tokens"] += output_tokens
    row["cost_usd"] += cost_usd


async def flush() -> None:
    events, _events[:] = list(_events), []
    usage = dict(_usage)
    _usage.clear()
    dirty = [st for st in registry.by_id.values() if st.dirty]
    for st in dirty:
        st.dirty = False
    if not (events or usage or dirty):
        return
    try:
        async with SessionLocal() as s:
            if events:
                await s.execute(Event.__table__.insert(), events)
            for (key_id, hour), row in usage.items():
                if key_id not in registry.by_id:
                    continue
                values = {"key_id": key_id, "hour": hour, **{k: int(v) if k != "cost_usd" else v for k, v in row.items()}}
                ins = (pg_insert if not settings.is_sqlite else sqlite_insert)(UsageHour).values(**values)
                await s.execute(ins.on_conflict_do_update(
                    index_elements=[UsageHour.key_id, UsageHour.hour],
                    set_={c: getattr(UsageHour, c) + values[c] for c in
                          ("requests", "blocked", "input_tokens", "output_tokens", "cost_usd")},
                ))
            for st in dirty:
                await s.execute(update(BrokerKey).where(BrokerKey.id == st.cfg.id).values(
                    status=st.status, risk_score=st.score,
                    risk_updated_at=dt.datetime.fromtimestamp(st.score_ts, dt.timezone.utc),
                    baseline=st.baseline.dump(),
                    last_used_at=dt.datetime.fromtimestamp(st.last_used, dt.timezone.utc) if st.last_used else None,
                ))
            await s.commit()
    except Exception:
        log.exception("flush failed; re-queueing events")
        _events[:0] = events
        for k, row in usage.items():
            cur = _usage[k]
            for field, v in row.items():
                cur[field] += v
        for st in dirty:
            st.dirty = True


async def run_forever() -> None:
    while True:
        await asyncio.sleep(settings.flush_interval)
        try:
            await flush()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("writer loop error")
