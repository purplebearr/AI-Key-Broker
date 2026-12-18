"""Admin UI: login, providers, keys, activity and settings."""
from __future__ import annotations

import datetime as dt
import json

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, desc, func, select

from .auth import COOKIE, MAX_AGE, authenticate, current_user, issue, set_password
from .config import settings
from .db import BrokerKey, Event, Provider, SessionLocal, Setting, UsageHour
from .engine.registry import registry
from .engine.state import now_s, runtime
from .security import display_prefix, encrypt, hash_key, new_broker_key
from .writer import flush, record_event

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
PROVIDER_DEFAULTS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _ints(raw: str) -> list[str]:
    return [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]


# ---------------------------------------------------------------- login

@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, error: str = ""):
    return templates.TemplateResponse(request, "login.html", {"error": error})


@router.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if not await authenticate(username, password):
        return templates.TemplateResponse(request, "login.html", {"error": "Incorrect username or password."},
                                          status_code=401)
    response = _redirect("/")
    response.set_cookie(COOKIE, issue(username), max_age=MAX_AGE, httponly=True,
                        samesite="lax", secure=settings.cookie_secure)
    return response


@router.post("/logout")
async def logout():
    response = _redirect("/login")
    response.delete_cookie(COOKIE)
    return response


# ---------------------------------------------------------------- dashboard

@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, user: str = Depends(current_user)):
    now = now_s()
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)
    async with SessionLocal() as s:
        keys = list((await s.execute(select(BrokerKey).order_by(BrokerKey.id))).scalars())
        providers = {p.id: p for p in (await s.execute(select(Provider))).scalars()}
        totals = dict((await s.execute(
            select(UsageHour.key_id, func.sum(UsageHour.requests)).where(UsageHour.hour >= since)
            .group_by(UsageHour.key_id))).all())
        spend = dict((await s.execute(
            select(UsageHour.key_id, func.sum(UsageHour.cost_usd)).where(UsageHour.hour >= since)
            .group_by(UsageHour.key_id))).all())
        events = list((await s.execute(select(Event).order_by(desc(Event.id)).limit(25))).scalars())
    rows = []
    for k in keys:
        st = registry.by_id.get(k.id)
        rows.append({
            "key": k, "provider": providers.get(k.provider_id),
            "status": st.status if st else k.status,
            "risk": round(st.current_score(now), 1) if st else k.risk_score,
            "requests_24h": int(totals.get(k.id) or 0),
            "spend_24h": float(spend.get(k.id) or 0.0),
            "learning": st.learning(now) if st else False,
        })
    return templates.TemplateResponse(request, "dashboard.html",
                                      {"user": user, "rows": rows, "events": events,
                                       "providers": list(providers.values())})


# ---------------------------------------------------------------- providers

@router.get("/providers", response_class=HTMLResponse)
async def providers_page(request: Request, user: str = Depends(current_user), created: str = ""):
    async with SessionLocal() as s:
        providers = list((await s.execute(select(Provider).order_by(Provider.id))).scalars())
        in_use = dict((await s.execute(select(BrokerKey.provider_id, func.count())
                                      .group_by(BrokerKey.provider_id))).all())
    return templates.TemplateResponse(request, "providers.html",
                                      {"user": user, "providers": providers, "in_use": in_use,
                                       "defaults": PROVIDER_DEFAULTS, "created": created})


@router.post("/providers")
async def create_provider(name: str = Form(...), kind: str = Form(...), api_key: str = Form(...),
                          base_url: str = Form(""), judge_model: str = Form(""),
                          user: str = Depends(current_user)):
    kind = kind if kind in PROVIDER_DEFAULTS else "openai"
    base = (base_url.strip() or PROVIDER_DEFAULTS[kind]).rstrip("/")
    async with SessionLocal() as s:
        p = Provider(name=name.strip()[:100] or kind, kind=kind, base_url=base,
                     api_key_enc=encrypt(api_key.strip()), judge_model=judge_model.strip())
        s.add(p)
        await s.commit()
        await s.refresh(p)
    await registry.refresh_provider(p.id)
    record_event(None, "admin", "provider_added", f"Provider {p.name!r} ({kind}) connected")
    return _redirect("/providers?created=1")


@router.post("/providers/{provider_id}/rotate")
async def rotate_provider(provider_id: int, api_key: str = Form(...), user: str = Depends(current_user)):
    async with SessionLocal() as s:
        p = await s.get(Provider, provider_id)
        if p:
            p.api_key_enc = encrypt(api_key.strip())
            await s.commit()
    await registry.refresh_provider(provider_id)
    record_event(None, "admin", "provider_rotated", f"Provider key rotated for provider {provider_id}")
    return _redirect("/providers")


@router.post("/providers/{provider_id}/delete")
async def delete_provider(provider_id: int, user: str = Depends(current_user)):
    async with SessionLocal() as s:
        count = (await s.execute(select(func.count()).select_from(BrokerKey)
                                 .where(BrokerKey.provider_id == provider_id))).scalar_one()
        if count:
            return _redirect("/providers")
        await s.execute(delete(Provider).where(Provider.id == provider_id))
        await s.commit()
    await registry.refresh_provider(provider_id)
    record_event(None, "admin", "provider_deleted", f"Provider {provider_id} removed")
    return _redirect("/providers")


# ---------------------------------------------------------------- keys

@router.get("/keys/new", response_class=HTMLResponse)
async def new_key_form(request: Request, user: str = Depends(current_user)):
    async with SessionLocal() as s:
        providers = list((await s.execute(select(Provider).order_by(Provider.id))).scalars())
    return templates.TemplateResponse(request, "key_new.html",
                                      {"user": user, "providers": providers,
                                       "learning_days": settings.learning_days})


@router.post("/keys")
async def create_key(request: Request, name: str = Form(...), provider_id: int = Form(...),
                     purpose: str = Form(""), allowed_models: str = Form(""), rpm_limit: int = Form(60),
                     daily_token_limit: str = Form(""), monthly_budget_usd: str = Form(""),
                     max_request_kb: int = Form(256), ip_allowlist: str = Form(""),
                     user: str = Depends(current_user)):
    raw = new_broker_key()
    now = dt.datetime.now(dt.timezone.utc)
    async with SessionLocal() as s:
        k = BrokerKey(
            name=name.strip()[:100] or "key", key_hash=hash_key(raw), prefix=display_prefix(raw),
            provider_id=provider_id, allowed_models=_ints(allowed_models), purpose=purpose.strip(),
            rpm_limit=max(1, rpm_limit),
            daily_token_limit=int(daily_token_limit) if daily_token_limit.strip() else None,
            monthly_budget_usd=float(monthly_budget_usd) if monthly_budget_usd.strip() else None,
            max_request_kb=max(1, max_request_kb), ip_allowlist=_ints(ip_allowlist),
            learning_until=now + dt.timedelta(days=settings.learning_days),
        )
        s.add(k)
        await s.commit()
        await s.refresh(k)
    await registry.load_key(k)
    record_event(k.id, "admin", "key_created", f"Key {k.name!r} created")
    return templates.TemplateResponse(request, "key_created.html", {"user": user, "key": k, "raw": raw})


@router.get("/keys/{key_id}", response_class=HTMLResponse)
async def key_detail(request: Request, key_id: int, user: str = Depends(current_user)):
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)
    async with SessionLocal() as s:
        k = await s.get(BrokerKey, key_id)
        if k is None:
            return _redirect("/")
        provider = await s.get(Provider, k.provider_id)
        providers = list((await s.execute(select(Provider).order_by(Provider.id))).scalars())
        events = list((await s.execute(select(Event).where(Event.key_id == key_id)
                                       .order_by(desc(Event.id)).limit(100))).scalars())
        usage = list((await s.execute(select(UsageHour).where(UsageHour.key_id == key_id, UsageHour.hour >= since)
                                      .order_by(UsageHour.hour))).scalars())
    st = registry.by_id.get(key_id)
    now = now_s()
    return templates.TemplateResponse(request, "key_detail.html", {
        "user": user, "key": k, "provider": provider, "providers": providers, "events": events,
        "usage": usage, "state": st, "risk": round(st.current_score(now), 1) if st else k.risk_score,
        "status": st.status if st else k.status,
        "learning": st.learning(now) if st else False,
        "requests_total": sum(u.requests for u in usage),
        "spend_total": sum(u.cost_usd for u in usage),
        "ladder": runtime.ladder,
    })


@router.post("/keys/{key_id}/update")
async def update_key(key_id: int, name: str = Form(...), provider_id: int = Form(...), purpose: str = Form(""),
                     allowed_models: str = Form(""), rpm_limit: int = Form(60),
                     daily_token_limit: str = Form(""), monthly_budget_usd: str = Form(""),
                     max_request_kb: int = Form(256), ip_allowlist: str = Form(""),
                     user: str = Depends(current_user)):
    async with SessionLocal() as s:
        k = await s.get(BrokerKey, key_id)
        if k is None:
            return _redirect("/")
        k.name = name.strip()[:100] or k.name
        k.provider_id = provider_id
        k.purpose = purpose.strip()
        k.allowed_models = _ints(allowed_models)
        k.rpm_limit = max(1, rpm_limit)
        k.daily_token_limit = int(daily_token_limit) if daily_token_limit.strip() else None
        k.monthly_budget_usd = float(monthly_budget_usd) if monthly_budget_usd.strip() else None
        k.max_request_kb = max(1, max_request_kb)
        k.ip_allowlist = _ints(ip_allowlist)
        await s.commit()
        await s.refresh(k)
    await registry.load_key(k)
    record_event(key_id, "admin", "key_updated", f"Key {k.name!r} settings updated")
    return _redirect(f"/keys/{key_id}")


@router.post("/keys/{key_id}/status")
async def change_status(key_id: int, action: str = Form(...), user: str = Depends(current_user)):
    """Owner override: restore, suspend or revoke a key."""
    target = {"restore": "active", "suspend": "suspended", "revoke": "revoked"}.get(action)
    if target is None:
        return _redirect(f"/keys/{key_id}")
    async with SessionLocal() as s:
        k = await s.get(BrokerKey, key_id)
        if k is None or k.status == "revoked":
            return _redirect(f"/keys/{key_id}")
        old = k.status
        k.status = target
        if target == "active":
            k.risk_score = 0.0
            k.risk_updated_at = dt.datetime.now(dt.timezone.utc)
        await s.commit()
        await s.refresh(k)
    st = await registry.load_key(k)
    if target == "active":
        st.score, st.score_ts = 0.0, now_s()
    record_event(key_id, "status", f"owner_{action}", f"Owner moved key from {old} to {target}", 0.0,
                 {"from": old, "to": target, "by": user})
    return _redirect(f"/keys/{key_id}")


@router.post("/keys/{key_id}/rotate")
async def rotate_key(request: Request, key_id: int, user: str = Depends(current_user)):
    raw = new_broker_key()
    async with SessionLocal() as s:
        k = await s.get(BrokerKey, key_id)
        if k is None:
            return _redirect("/")
        k.key_hash, k.prefix = hash_key(raw), display_prefix(raw)
        await s.commit()
        await s.refresh(k)
    await registry.load_key(k)
    record_event(key_id, "admin", "key_rotated", f"Key {k.name!r} rotated")
    return templates.TemplateResponse(request, "key_created.html", {"user": user, "key": k, "raw": raw,
                                                                    "rotated": True})


@router.post("/keys/{key_id}/delete")
async def delete_key(key_id: int, user: str = Depends(current_user)):
    async with SessionLocal() as s:
        await s.execute(delete(BrokerKey).where(BrokerKey.id == key_id))
        await s.commit()
    registry.drop_key(key_id)
    record_event(None, "admin", "key_deleted", f"Key {key_id} deleted")
    return _redirect("/")


# ---------------------------------------------------------------- activity & settings

@router.get("/activity", response_class=HTMLResponse)
async def activity(request: Request, user: str = Depends(current_user), kind: str = "", limit: int = 200):
    stmt = select(Event).order_by(desc(Event.id)).limit(min(limit, 1000))
    if kind:
        stmt = stmt.where(Event.kind == kind)
    async with SessionLocal() as s:
        events = list((await s.execute(stmt)).scalars())
        names = dict((await s.execute(select(BrokerKey.id, BrokerKey.name))).all())
    return templates.TemplateResponse(request, "activity.html",
                                      {"user": user, "events": events, "names": names, "kind": kind})


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, user: str = Depends(current_user), saved: str = ""):
    async with SessionLocal() as s:
        row = await s.get(Setting, "runtime")
    return templates.TemplateResponse(request, "settings.html", {
        "user": user, "ladder": runtime.ladder, "webhook_url": runtime.webhook_url,
        "blocklist": "\n".join(runtime.blocklist), "sample_rate": runtime.purpose_sample_rate,
        "half_life": runtime.half_life_s / 3600,
        "prices": json.dumps((row.value or {}).get("prices") or {}, indent=2) if row else "{}",
        "saved": saved,
    })


@router.post("/settings")
async def save_settings(watch: float = Form(15), throttle: float = Form(35), suspend: float = Form(60),
                        revoke: float = Form(85), throttle_factor: float = Form(0.25),
                        webhook_url: str = Form(""), blocklist: str = Form(""),
                        purpose_sample_rate: float = Form(0.05), risk_half_life_hours: float = Form(12),
                        prices: str = Form("{}"), user: str = Depends(current_user)):
    try:
        price_overrides = json.loads(prices) if prices.strip() else {}
    except json.JSONDecodeError:
        price_overrides = {}
    value = {
        "ladder": {"watch": watch, "throttle": throttle, "suspend": suspend, "revoke": revoke,
                   "throttle_factor": min(max(throttle_factor, 0.01), 1.0)},
        "webhook_url": webhook_url.strip(),
        "blocklist": [t.strip() for t in blocklist.splitlines() if t.strip()],
        "purpose_sample_rate": min(max(purpose_sample_rate, 0.0), 1.0),
        "risk_half_life_hours": max(risk_half_life_hours, 0.1),
        "prices": price_overrides,
    }
    async with SessionLocal() as s:
        row = await s.get(Setting, "runtime")
        if row is None:
            s.add(Setting(key="runtime", value=value))
        else:
            row.value = value
        await s.commit()
    await registry.load_settings()
    record_event(None, "admin", "settings_saved", "Detection settings updated")
    return _redirect("/settings?saved=1")


@router.post("/password")
async def change_password(password: str = Form(...), user: str = Depends(current_user)):
    if len(password) >= 8:
        await set_password(user, password)
        record_event(None, "admin", "password_changed", f"Password changed for {user}")
    return _redirect("/settings?saved=1")


@router.post("/flush")
async def flush_now(user: str = Depends(current_user)):
    await flush()
    return _redirect("/activity")
