"""The check pipeline, cheapest first.

  1. key status          (memory lookup)
  2. conditions          (size, rate, model, location, budget)
  3. content safety      (local regex scan)
  4. purpose check       (LLM call; sampled when healthy, always on watch)

Clear violations are blocked immediately. Anything merely unusual adds risk
points, and the ladder in state.py turns a rising score into watch / throttle /
suspend / revoke.
"""
from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass

import httpx

from . import content, judge, notify
from .registry import ProviderInfo, registry
from .state import KeyState, network_of, runtime
from ..writer import record_event, record_usage

# risk points
P_SIZE_SPIKE = 6.0
P_NEW_NETWORK = 8.0
P_ODD_HOUR = 4.0
P_VOLUME_SPIKE = 10.0
P_RATE_LIMIT = 3.0
P_BAD_MODEL = 12.0
P_OFF_NETWORK = 25.0
P_CONTENT_FLAG = 10.0
P_CONTENT_BLOCK = 30.0
P_PURPOSE_UNCLEAR = 5.0
P_PURPOSE_MISMATCH = 25.0
P_OVER_BUDGET = 5.0


@dataclass
class Decision:
    allowed: bool
    status_code: int = 200
    code: str = ""
    message: str = ""
    retry_after: int | None = None


ALLOW = Decision(True)

_STATUS_BLOCK = {
    "revoked": (403, "key_revoked", "This key has been revoked."),
    "suspended": (403, "key_suspended", "This key is suspended pending owner review."),
}


def _penalize(st: KeyState, points: float, code: str, message: str, now: float,
              detail: dict | None = None, kind: str = "flag") -> None:
    change = st.add_points(points, now)
    record_event(st.cfg.id, kind, code, message, points, detail)
    if change:
        old, new = change
        detail = {"from": old, "to": new, "risk": round(st.score, 1)}
        record_event(st.cfg.id, "status", f"status_{new}",
                     f"Key moved from {old} to {new} (risk {st.score:.0f})", 0.0, detail)
        _notify_status(st, old, new, code, message, detail)


def _notify_status(st: KeyState, old: str, new: str, code: str, message: str, detail: dict) -> None:
    """Tell the owner on every rung of the ladder, without blocking the request."""
    from ..http import upstream_client
    try:
        client = upstream_client()
    except RuntimeError:  # no client yet (tests, startup)
        return
    notify.fire(client, {"event": "key_status_changed", "key_id": st.cfg.id, "key_name": st.cfg.name,
                         "from": old, "to": new, "risk": detail["risk"], "trigger": code,
                         "message": message})


def status_gate(st: KeyState, now: float) -> Decision:
    st.reconcile(now)  # let a decayed score relax watch/throttle before we judge
    blocked = _STATUS_BLOCK.get(st.status)
    if blocked:
        code, name, msg = blocked
        return Decision(False, code, name, msg)
    return ALLOW


def conditions(st: KeyState, model: str, body_size: int, ip: str, now: float) -> Decision:
    cfg = st.cfg
    if body_size > cfg.max_request_bytes:
        _penalize(st, P_SIZE_SPIKE, "oversize_request",
                  f"Request body {body_size} bytes exceeds the {cfg.max_request_bytes} byte limit", now, kind="block")
        return Decision(False, 413, "request_too_large", "Request body exceeds this key's size limit.")

    if cfg.allowed_models and model and model not in cfg.allowed_models:
        _penalize(st, P_BAD_MODEL, "model_not_allowed", f"Requested model {model!r} is not allowed for this key",
                  now, {"model": model}, kind="block")
        return Decision(False, 403, "model_not_allowed", f"Model {model!r} is not allowed for this key.")

    if cfg.ip_networks and ip:
        try:
            addr = ipaddress.ip_address(ip)
            inside = any(addr in net for net in cfg.ip_networks)
        except ValueError:
            inside = False
        if not inside:
            _penalize(st, P_OFF_NETWORK, "ip_not_allowed", f"Request from {ip} is outside this key's allowlist",
                      now, {"ip": ip}, kind="block")
            return Decision(False, 403, "ip_not_allowed", "Requests from this address are not allowed for this key.")

    if not st.rate_allow(now):
        _penalize(st, P_RATE_LIMIT, "rate_limited",
                  f"Rate limit of {st.effective_rpm()}/min reached"
                  + (" (throttled)" if st.status == "throttled" else ""), now, kind="block")
        return Decision(False, 429, "rate_limited", "Rate limit exceeded for this key.", retry_after=60)

    st.roll_periods(now)
    if cfg.daily_token_limit is not None and st.day_tokens >= cfg.daily_token_limit:
        _penalize(st, P_OVER_BUDGET, "daily_tokens_exhausted",
                  f"Daily token limit of {cfg.daily_token_limit} reached", now, kind="block")
        return Decision(False, 429, "daily_token_limit", "Daily token limit reached for this key.", retry_after=3600)
    if cfg.monthly_budget_usd is not None and st.month_cost >= cfg.monthly_budget_usd:
        _penalize(st, P_OVER_BUDGET, "budget_exhausted",
                  f"Monthly budget of ${cfg.monthly_budget_usd:.2f} reached", now, kind="block")
        return Decision(False, 402, "budget_exhausted", "Monthly budget reached for this key.")
    return ALLOW


def observe(st: KeyState, body_size: int, ip: str, now: float, hour_utc: int, epoch_hour: int) -> None:
    """Update the baseline and raise risk for behaviour that departs from it.

    During the learning window everything is recorded and nothing is penalized.
    """
    b = st.baseline
    b.roll_hour(epoch_hour)
    net = network_of(ip) if ip else "unknown"
    learning = st.learning(now)

    if not learning:
        # Scale floors at a quarter of the mean so a key with very uniform traffic
        # (std ~ 0) still has a sane threshold instead of flagging every request.
        if b.size.n > 30:
            scale = max(b.size.std, b.size.mean * 0.25)
            if body_size > b.size.mean + 4 * scale and body_size > 4096:
                _penalize(st, P_SIZE_SPIKE, "size_anomaly",
                          f"Request size {body_size} B is far above this key's normal {b.size.mean:.0f} B", now)
        if net != "unknown" and net not in b.nets and len(b.nets) >= 1:
            _penalize(st, P_NEW_NETWORK, "new_network", f"First request from network {net}", now, {"network": net})
        if b.hours[hour_utc] == 0 and b.total >= 200:
            _penalize(st, P_ODD_HOUR, "odd_hour", f"First traffic in the {hour_utc:02d}:00 UTC hour", now)
        vol_scale = max(b.vol.std, b.vol.mean * 0.5)
        if (b.vol.n > 24 and b.cur_count > b.vol.mean + 5 * vol_scale
                and b.cur_count > 20 and b.spike_flagged_hour != epoch_hour):
            b.spike_flagged_hour = epoch_hour
            _penalize(st, P_VOLUME_SPIKE, "volume_spike",
                      f"{b.cur_count} requests this hour against a normal {b.vol.mean:.0f}", now)

    b.hours[hour_utc] += 1
    b.cur_count += 1
    b.size.add(body_size)
    if net != "unknown":
        b.nets[net] = b.nets.get(net, 0) + 1
    st.requests_seen += 1
    st.last_used = now
    st.dirty = True


def wants_purpose_check(st: KeyState, now: float) -> bool:
    if not st.cfg.purpose.strip():
        return False
    if st.learning(now):
        return False
    if st.status in {"watch", "throttled"}:
        return True
    return random.random() < runtime.purpose_sample_rate


async def purpose_check(st: KeyState, provider: ProviderInfo, text: str, client: httpx.AsyncClient,
                        now: float) -> Decision:
    verdict, reason = await judge.check(client, provider, st.cfg.purpose, text)
    if verdict == "mismatch":
        _penalize(st, P_PURPOSE_MISMATCH, "purpose_mismatch",
                  f"Request does not match the key's declared purpose: {reason}", now,
                  {"reason": reason}, kind="block")
        return Decision(False, 403, "purpose_mismatch", "This request is outside the declared purpose of the key.")
    if verdict == "unclear":
        _penalize(st, P_PURPOSE_UNCLEAR, "purpose_unclear",
                  f"Request may be outside the key's declared purpose: {reason}", now, {"reason": reason})
    return ALLOW


def content_check(st: KeyState, text: str, now: float) -> Decision:
    findings = content.scan(text, runtime.blocklist)
    for f in findings:
        if f.severity == "block":
            _penalize(st, P_CONTENT_BLOCK, f.code, f.message, now, kind="block")
            return Decision(False, 400, f.code, f.message)
    for f in findings:
        _penalize(st, P_CONTENT_FLAG, f.code, f.message, now)
    return ALLOW


def note_block(st: KeyState | None) -> None:
    if st is not None:
        record_usage(st.cfg.id, blocked=1)
