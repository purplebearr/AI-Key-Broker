"""The hot path: authenticate a broker key, run the checks, forward upstream."""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any

import orjson
from fastapi import APIRouter, Request, Response
from fastapi.responses import StreamingResponse

from .config import settings
from .engine import extract, gate
from .engine.pricing import prices
from .engine.registry import registry
from .engine.state import now_s
from .http import upstream_client
from .security import hash_key
from .writer import record_event, record_usage

log = logging.getLogger("broker.proxy")
router = APIRouter()

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
              "te", "trailer", "transfer-encoding", "upgrade", "content-length",
              "host", "authorization", "x-api-key", "content-encoding", "accept-encoding"}


def json_response(payload: dict, status: int, headers: dict[str, str] | None = None) -> Response:
    return Response(content=orjson.dumps(payload), status_code=status, headers=headers,
                    media_type="application/json")


def _error(status: int, code: str, message: str, retry_after: int | None = None) -> Response:
    headers = {"retry-after": str(retry_after)} if retry_after else None
    return json_response({"error": {"type": code, "message": message}}, status, headers)


def _client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
        real = request.headers.get("x-real-ip")
        if real:
            return real.strip()
    return request.client.host if request.client else ""


def _presented_key(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.headers.get("x-api-key", "").strip()


@router.api_route("/v1/{path:path}", methods=["POST", "GET", "DELETE"])
async def proxy(path: str, request: Request) -> Response:
    now = now_s()
    raw_key = _presented_key(request)
    if not raw_key:
        return _error(401, "authentication_error", "Provide a broker key as a bearer token or x-api-key header.")

    st = registry.by_hash.get(hash_key(raw_key))
    if st is None:
        record_event(None, "block", "unknown_key", "Request with an unrecognised broker key", 0.0,
                     {"ip": _client_ip(request), "path": path})
        return _error(401, "authentication_error", "Unknown broker key.")

    decision = gate.status_gate(st, now)
    if not decision.allowed:
        gate.note_block(st)
        return _error(decision.status_code, decision.code, decision.message)

    provider = registry.providers.get(st.cfg.provider_id)
    if provider is None:
        return _error(503, "provider_unavailable", "The upstream provider for this key is not configured.")

    body = await request.body()
    payload: dict[str, Any] = {}
    if body:
        try:
            parsed = orjson.loads(body)
            payload = parsed if isinstance(parsed, dict) else {}
        except orjson.JSONDecodeError:
            payload = {}
    model = str(payload.get("model") or "")
    ip = _client_ip(request)

    decision = gate.conditions(st, model, len(body), ip, now)
    if not decision.allowed:
        gate.note_block(st)
        return _error(decision.status_code, decision.code, decision.message, decision.retry_after)

    text = extract.prompt_text(payload) if payload else ""
    decision = gate.content_check(st, text, now)
    if not decision.allowed:
        gate.note_block(st)
        return _error(decision.status_code, decision.code, decision.message)

    if text and gate.wants_purpose_check(st, now):
        decision = await gate.purpose_check(st, provider, text, upstream_client(), now)
        if not decision.allowed:
            gate.note_block(st)
            return _error(decision.status_code, decision.code, decision.message)

    utc = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    gate.observe(st, len(body), ip, now, utc.hour, int(now // 3600))
    record_usage(st.cfg.id, requests=1)

    wants_stream = bool(payload.get("stream")) or "text/event-stream" in request.headers.get("accept", "")
    return await _forward(request, path, body, provider, st, model, wants_stream)


def _upstream_headers(request: Request, provider) -> dict[str, str]:
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP}
    if provider.kind == "anthropic":
        headers["x-api-key"] = provider.api_key
        headers.setdefault("anthropic-version", "2023-06-01")
    else:
        headers["authorization"] = f"Bearer {provider.api_key}"
    return headers


def _response_headers(upstream_headers) -> dict[str, str]:
    return {k: v for k, v in upstream_headers.items() if k.lower() not in HOP_BY_HOP}


async def _forward(request: Request, path: str, body: bytes, provider, st, model: str,
                   wants_stream: bool) -> Response:
    client = upstream_client()
    url = f"{provider.base_url}/v1/{path}"
    headers = _upstream_headers(request, provider)
    params = dict(request.query_params)

    req = client.build_request(request.method, url, headers=headers, content=body or None, params=params)
    # Only pay for the streaming machinery when the client actually asked for a stream.
    try:
        upstream = await client.send(req, stream=wants_stream)
    except Exception as exc:  # network failure reaching the provider
        log.warning("upstream error for key %s: %s", st.cfg.id, exc)
        record_event(st.cfg.id, "flag", "upstream_error", f"Upstream request failed: {type(exc).__name__}")
        return _error(502, "upstream_error", "The upstream provider could not be reached.")

    ctype = upstream.headers.get("content-type", "")
    if wants_stream and "text/event-stream" in ctype:
        return StreamingResponse(_stream(upstream, st, model), status_code=upstream.status_code,
                                 headers=_response_headers(upstream.headers), media_type=ctype)

    if wants_stream:  # asked for a stream, got a normal body (usually an error)
        try:
            payload_bytes = await upstream.aread()
        finally:
            await upstream.aclose()
    else:
        payload_bytes = upstream.content
    _account(st, model, payload_bytes)
    return Response(content=payload_bytes, status_code=upstream.status_code,
                    headers=_response_headers(upstream.headers), media_type=ctype or None)


def _account(st, model: str, payload_bytes: bytes) -> None:
    try:
        payload = orjson.loads(payload_bytes)
    except orjson.JSONDecodeError:
        return
    if not isinstance(payload, dict):
        return
    inp, out = extract.usage_of(payload)
    if not (inp or out):
        return
    used_model = str(payload.get("model") or model)
    cost = prices.cost(used_model, inp, out)
    st.day_tokens += inp + out
    st.month_cost += cost
    record_usage(st.cfg.id, input_tokens=inp, output_tokens=out, cost_usd=cost)


async def _stream(upstream, st, model: str):
    """Pass SSE chunks through untouched while accumulating usage from the stream."""
    inp = out = 0
    used_model = model
    try:
        async for chunk in upstream.aiter_raw():
            yield chunk
            for line in chunk.split(b"\n"):
                if not line.startswith(b"data:"):
                    continue
                data = line[5:].strip()
                if not data or data == b"[DONE]":
                    continue
                try:
                    event = orjson.loads(data)
                except orjson.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                if event.get("model"):
                    used_model = str(event["model"])
                for holder in (event, event.get("message") or {}):
                    if isinstance(holder, dict) and holder.get("usage"):
                        i, o = extract.usage_of(holder)
                        inp = max(inp, i)
                        out = max(out, o)
    finally:
        await upstream.aclose()
        if inp or out:
            cost = prices.cost(used_model, inp, out)
            st.day_tokens += inp + out
            st.month_cost += cost
            record_usage(st.cfg.id, input_tokens=inp, output_tokens=out, cost_usd=cost)
