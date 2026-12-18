"""Loads keys, providers and settings from the database into memory."""
from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass

from sqlalchemy import func, select

from ..config import settings
from ..db import BrokerKey, Provider, SessionLocal, Setting, UsageHour
from ..security import decrypt
from .pricing import prices
from .state import Baseline, KeyConfig, KeyState, Ladder, runtime


@dataclass
class ProviderInfo:
    id: int
    name: str
    kind: str
    base_url: str
    api_key: str
    judge_model: str


class Registry:
    def __init__(self) -> None:
        self.by_hash: dict[str, KeyState] = {}
        self.by_id: dict[int, KeyState] = {}
        self.hash_of: dict[int, str] = {}
        self.providers: dict[int, ProviderInfo] = {}

    async def load_all(self) -> None:
        await self.load_settings()
        async with SessionLocal() as s:
            for p in (await s.execute(select(Provider))).scalars():
                self._put_provider(p)
            keys = list((await s.execute(select(BrokerKey))).scalars())
        for k in keys:
            await self.load_key(k)

    async def load_settings(self) -> None:
        async with SessionLocal() as s:
            row = await s.get(Setting, "runtime")
        v = row.value if row else {}
        lad = v.get("ladder") or {}
        runtime.ladder = Ladder(**{k: float(lad[k]) for k in ("watch", "throttle", "suspend", "revoke", "throttle_factor") if k in lad})
        runtime.webhook_url = v.get("webhook_url", "") or ""
        runtime.blocklist = [t for t in (v.get("blocklist") or []) if t]
        runtime.purpose_sample_rate = float(v.get("purpose_sample_rate", settings.purpose_sample_rate))
        runtime.half_life_s = float(v.get("risk_half_life_hours", settings.risk_half_life_hours)) * 3600
        prices.set_overrides(v.get("prices"))

    def _put_provider(self, p: Provider) -> None:
        self.providers[p.id] = ProviderInfo(p.id, p.name, p.kind, p.base_url.rstrip("/"), decrypt(p.api_key_enc), p.judge_model or "")

    async def refresh_provider(self, provider_id: int) -> None:
        async with SessionLocal() as s:
            p = await s.get(Provider, provider_id)
        if p is None:
            self.providers.pop(provider_id, None)
        else:
            self._put_provider(p)

    @staticmethod
    def _config(k: BrokerKey) -> KeyConfig:
        nets = []
        for cidr in k.ip_allowlist or []:
            try:
                nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue
        lu = k.learning_until
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=dt.timezone.utc)
        return KeyConfig(
            id=k.id, name=k.name, provider_id=k.provider_id,
            allowed_models=frozenset(m for m in (k.allowed_models or []) if m),
            purpose=k.purpose or "", rpm_limit=max(1, k.rpm_limit),
            daily_token_limit=k.daily_token_limit, monthly_budget_usd=k.monthly_budget_usd,
            max_request_bytes=max(1, k.max_request_kb) * 1024, ip_networks=tuple(nets),
            learning_until=lu.timestamp(),
        )

    async def load_key(self, k: BrokerKey) -> KeyState:
        """Insert or refresh a key. Live counters and rate windows survive a config refresh."""
        cfg = self._config(k)
        existing = self.by_id.get(k.id)
        if existing is not None:
            existing.cfg = cfg
            existing.status = k.status
            existing.score = k.risk_score
            existing.score_ts = _ts(k.risk_updated_at)
            if not k.baseline:
                existing.baseline = Baseline()
            old_hash = self.hash_of.get(k.id)
            if old_hash != k.key_hash:
                self.by_hash.pop(old_hash, None)
                self.by_hash[k.key_hash] = existing
                self.hash_of[k.id] = k.key_hash
            return existing
        st = KeyState(cfg=cfg, status=k.status, score=k.risk_score, score_ts=_ts(k.risk_updated_at),
                      baseline=Baseline.load(k.baseline))
        now = dt.datetime.now(dt.timezone.utc)
        st.day, st.month = now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        month_start = day_start.replace(day=1)
        async with SessionLocal() as s:
            tok = (await s.execute(select(func.coalesce(func.sum(UsageHour.input_tokens + UsageHour.output_tokens), 0))
                                   .where(UsageHour.key_id == k.id, UsageHour.hour >= day_start))).scalar_one()
            cost = (await s.execute(select(func.coalesce(func.sum(UsageHour.cost_usd), 0.0))
                                    .where(UsageHour.key_id == k.id, UsageHour.hour >= month_start))).scalar_one()
        st.day_tokens, st.month_cost = int(tok), float(cost)
        self.by_id[k.id] = st
        self.by_hash[k.key_hash] = st
        self.hash_of[k.id] = k.key_hash
        return st

    def drop_key(self, key_id: int) -> None:
        self.by_id.pop(key_id, None)
        h = self.hash_of.pop(key_id, None)
        if h:
            self.by_hash.pop(h, None)


def _ts(d: dt.datetime) -> float:
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.timestamp()


registry = Registry()
