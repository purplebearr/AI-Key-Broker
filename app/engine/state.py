"""In-memory hot-path state: key cache, rate windows, counters, baselines and risk.

Every request is served from memory. Nothing here touches the database; the
background writer (app/writer.py) persists dirty state and events in batches.
The broker runs as a single process per deployment, so this state is authoritative.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import math
import time
from dataclasses import dataclass, field
from typing import Any

STATUSES = ("active", "watch", "throttled", "suspended", "revoked")
STICKY = {"suspended", "revoked"}


@dataclass
class Ladder:
    watch: float = 15.0
    throttle: float = 35.0
    suspend: float = 60.0
    revoke: float = 85.0
    throttle_factor: float = 0.25  # throttled keys get this share of their rpm

    def status_for(self, score: float) -> str:
        if score >= self.revoke:
            return "revoked"
        if score >= self.suspend:
            return "suspended"
        if score >= self.throttle:
            return "throttled"
        if score >= self.watch:
            return "watch"
        return "active"


@dataclass
class Runtime:
    """Owner-editable settings, cached in memory."""
    ladder: Ladder = field(default_factory=Ladder)
    webhook_url: str = ""
    blocklist: list[str] = field(default_factory=list)
    purpose_sample_rate: float = 0.05
    half_life_s: float = 12 * 3600


runtime = Runtime()


class Welford:
    """Streaming mean/variance."""
    __slots__ = ("n", "mean", "m2")

    def __init__(self, n: int = 0, mean: float = 0.0, m2: float = 0.0) -> None:
        self.n, self.mean, self.m2 = n, mean, m2

    def add(self, x: float) -> None:
        self.n += 1
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    @property
    def std(self) -> float:
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0

    def dump(self) -> list[float]:
        return [self.n, self.mean, self.m2]


_NET_CACHE: dict[str, str] = {}


def network_of(ip: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) an address belongs to. Cached: ipaddress is slow."""
    hit = _NET_CACHE.get(ip)
    if hit is not None:
        return hit
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    prefix = 24 if addr.version == 4 else 48
    net = str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    if len(_NET_CACHE) >= 20_000:
        _NET_CACHE.clear()
    _NET_CACHE[ip] = net
    return net


@dataclass
class Baseline:
    """What 'normal' looks like for one key: hours, networks, sizes, hourly volume."""
    hours: list[int] = field(default_factory=lambda: [0] * 24)
    nets: dict[str, int] = field(default_factory=dict)
    size: Welford = field(default_factory=Welford)
    vol: Welford = field(default_factory=Welford)
    cur_hour: int = 0  # epoch hour
    cur_count: int = 0
    spike_flagged_hour: int = -1

    @classmethod
    def load(cls, d: dict[str, Any] | None) -> "Baseline":
        b = cls()
        if not d:
            return b
        b.hours = list(d.get("hours") or [0] * 24)[:24] + [0] * max(0, 24 - len(d.get("hours") or []))
        b.nets = dict(d.get("nets") or {})
        b.size = Welford(*(d.get("size") or [0, 0.0, 0.0]))
        b.vol = Welford(*(d.get("vol") or [0, 0.0, 0.0]))
        b.cur_hour = int(d.get("cur_hour") or 0)
        b.cur_count = int(d.get("cur_count") or 0)
        return b

    def dump(self) -> dict[str, Any]:
        # Cap stored networks so a key hit from many places cannot bloat the row.
        nets = self.nets
        if len(nets) > 500:
            nets = dict(sorted(nets.items(), key=lambda kv: kv[1], reverse=True)[:500])
        return {"hours": self.hours, "nets": nets, "size": self.size.dump(), "vol": self.vol.dump(),
                "cur_hour": self.cur_hour, "cur_count": self.cur_count}

    def roll_hour(self, epoch_hour: int) -> None:
        if epoch_hour == self.cur_hour:
            return
        if self.cur_hour:
            self.vol.add(self.cur_count)
            # Hours with zero traffic between the last active hour and now (cap to a week).
            for _ in range(min(epoch_hour - self.cur_hour - 1, 168)):
                self.vol.add(0)
        self.cur_hour, self.cur_count = epoch_hour, 0

    @property
    def total(self) -> int:
        return sum(self.hours)


@dataclass
class KeyConfig:
    id: int
    name: str
    provider_id: int
    allowed_models: frozenset[str]
    purpose: str
    rpm_limit: int
    daily_token_limit: int | None
    monthly_budget_usd: float | None
    max_request_bytes: int
    ip_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    learning_until: float  # epoch seconds


@dataclass
class KeyState:
    cfg: KeyConfig
    status: str
    score: float
    score_ts: float
    baseline: Baseline
    # rate window (sliding approximation over two fixed 60s windows)
    win_start: float = 0.0
    win_count: int = 0
    prev_count: int = 0
    # counters seeded from the database at load
    day: str = ""
    day_tokens: int = 0
    month: str = ""
    month_cost: float = 0.0
    requests_seen: int = 0
    last_used: float = 0.0
    dirty: bool = False

    # ---- risk ----
    def current_score(self, now: float) -> float:
        if self.score <= 0:
            return 0.0
        decayed = self.score * 0.5 ** ((now - self.score_ts) / runtime.half_life_s)
        return decayed if decayed > 0.05 else 0.0

    def add_points(self, points: float, now: float) -> tuple[str, str] | None:
        """Add risk points. Returns (old_status, new_status) when the status changes."""
        self.score = min(100.0, self.current_score(now) + points)
        self.score_ts = now
        self.dirty = True
        return self.reconcile(now)

    def reconcile(self, now: float) -> tuple[str, str] | None:
        """Move status up or down the ladder to match the (decayed) score.

        Watch and throttle relax automatically as the score decays. Suspend and
        revoke are sticky: only the owner can lift a suspension, and revocation is final.
        """
        old = self.status
        if old in STICKY:
            target = runtime.ladder.status_for(self.current_score(now))
            if old == "suspended" and target == "revoked":
                self.status = "revoked"
                self.dirty = True
                return old, "revoked"
            return None
        target = runtime.ladder.status_for(self.current_score(now))
        if target != old:
            self.status = target
            self.dirty = True
            return old, target
        return None

    # ---- limits ----
    def effective_rpm(self) -> int:
        if self.status == "throttled":
            return max(1, int(self.cfg.rpm_limit * runtime.ladder.throttle_factor))
        return self.cfg.rpm_limit

    def rate_allow(self, now: float) -> bool:
        start = now - (now % 60)
        if start != self.win_start:
            self.prev_count = self.win_count if start - self.win_start == 60 else 0
            self.win_start, self.win_count = start, 0
        weight = 1.0 - (now - start) / 60.0
        if self.win_count + self.prev_count * weight >= self.effective_rpm():
            return False
        self.win_count += 1
        return True

    def roll_periods(self, now: float) -> None:
        t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
        day, month = t.strftime("%Y-%m-%d"), t.strftime("%Y-%m")
        if day != self.day:
            self.day, self.day_tokens = day, 0
        if month != self.month:
            self.month, self.month_cost = month, 0.0

    def learning(self, now: float) -> bool:
        return now < self.cfg.learning_until or self.baseline.total < _min_requests()


def _min_requests() -> int:
    from ..config import settings
    return settings.learning_min_requests


def now_s() -> float:
    return time.time()
