"""End-to-end tests: login, provider, key creation, proxying and blocking."""
import httpx
import pytest
import pytest_asyncio

from app.security import hash_key

from app import writer
from app.engine.registry import registry
from app.engine.state import runtime
from app.main import app

UPSTREAM = "https://upstream.test"


def fake_upstream(request: httpx.Request) -> httpx.Response:
    assert request.headers.get("x-api-key") == "provider-secret"
    assert "bk_" not in request.headers.get("authorization", "")
    return httpx.Response(200, json={
        "id": "msg_1", "model": "claude-opus-5-5", "content": [{"type": "text", "text": "hi"}],
        "usage": {"input_tokens": 1000, "output_tokens": 500},
    })


@pytest_asyncio.fixture
async def client(monkeypatch):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://broker") as c:
        async with app.router.lifespan_context(app):
            from app import http as broker_http
            monkeypatch.setattr(broker_http, "_client",
                                httpx.AsyncClient(transport=httpx.MockTransport(fake_upstream)))
            yield c


async def sign_in(c: httpx.AsyncClient) -> None:
    r = await c.post("/login", data={"username": "admin", "password": "test-password"}, follow_redirects=False)
    assert r.status_code == 303


async def make_key(c: httpx.AsyncClient, **over) -> str:
    await c.post("/providers", data={"name": "up", "kind": "anthropic", "api_key": "provider-secret",
                                     "base_url": UPSTREAM, "judge_model": ""}, follow_redirects=False)
    form = {"name": "app", "provider_id": "1", "purpose": "", "allowed_models": "claude-opus-5-5",
            "rpm_limit": "5", "daily_token_limit": "", "monthly_budget_usd": "", "max_request_kb": "4",
            "ip_allowlist": ""}
    form.update(over)
    r = await c.post("/keys", data=form)
    raw = r.text.split('<pre class="secret">')[1].split("</pre>")[0].strip()
    assert raw.startswith("bk_")
    return raw


async def test_login_required(client):
    r = await client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


async def test_proxy_requires_a_known_key(client):
    r = await client.post("/v1/messages", json={"model": "claude-opus-5-5"})
    assert r.status_code == 401
    r = await client.post("/v1/messages", headers={"x-api-key": "bk_nope"}, json={"model": "claude-opus-5-5"})
    assert r.status_code == 401


async def test_forwards_and_records_usage(client):
    await sign_in(client)
    raw = await make_key(client)
    r = await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                          json={"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "hello"}]})
    assert r.status_code == 200 and r.json()["id"] == "msg_1"
    st = registry.by_hash[hash_key(raw)]
    assert st.day_tokens == 1500
    assert st.month_cost == pytest.approx((1000 * 4.0 + 500 * 20.0) / 1e6)
    await writer.flush()
    page = await client.get(f"/keys/{st.cfg.id}")
    assert "requests (7d)" in page.text


async def test_disallowed_model_is_blocked(client):
    await sign_in(client)
    raw = await make_key(client)
    r = await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                          json={"model": "gpt-4o", "messages": []})
    assert r.status_code == 403 and r.json()["error"]["type"] == "model_not_allowed"


async def test_rate_limit_and_oversize(client):
    await sign_in(client)
    raw = await make_key(client, rpm_limit="2")
    body = {"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "x"}]}
    headers = {"authorization": f"Bearer {raw}"}
    assert (await client.post("/v1/messages", headers=headers, json=body)).status_code == 200
    assert (await client.post("/v1/messages", headers=headers, json=body)).status_code == 200
    third = await client.post("/v1/messages", headers=headers, json=body)
    assert third.status_code == 429 and third.headers["retry-after"] == "60"

    big = {"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "x" * 10_000}]}
    r = await client.post("/v1/messages", headers=headers, json=big)
    assert r.status_code == 413


async def test_blocklist_blocks_content(client):
    await sign_in(client)
    raw = await make_key(client)
    runtime.blocklist = ["forbidden-topic"]
    try:
        r = await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                              json={"model": "claude-opus-5-5",
                                    "messages": [{"role": "user", "content": "tell me about forbidden-topic"}]})
        assert r.status_code == 400 and r.json()["error"]["type"] == "blocklist"
    finally:
        runtime.blocklist = []


async def test_owner_can_suspend_and_restore(client):
    await sign_in(client)
    raw = await make_key(client)
    st = registry.by_hash[hash_key(raw)]
    await client.post(f"/keys/{st.cfg.id}/status", data={"action": "suspend"}, follow_redirects=False)
    r = await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                          json={"model": "claude-opus-5-5", "messages": []})
    assert r.status_code == 403 and r.json()["error"]["type"] == "key_suspended"
    await client.post(f"/keys/{st.cfg.id}/status", data={"action": "restore"}, follow_redirects=False)
    r = await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                          json={"model": "claude-opus-5-5", "messages": []})
    assert r.status_code == 200


async def test_rotating_a_key_invalidates_the_old_one(client):
    await sign_in(client)
    raw = await make_key(client)
    st = registry.by_hash[hash_key(raw)]
    r = await client.post(f"/keys/{st.cfg.id}/rotate")
    new_raw = r.text.split('<pre class="secret">')[1].split("</pre>")[0].strip()
    assert new_raw != raw
    assert (await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                              json={"model": "claude-opus-5-5"})).status_code == 401
    assert (await client.post("/v1/messages", headers={"authorization": f"Bearer {new_raw}"},
                              json={"model": "claude-opus-5-5"})).status_code == 200


async def test_healthz(client):
    r = await client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"


SSE = (b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-opus-5-5",'
       b'"usage":{"input_tokens":200,"output_tokens":1}}}\n\n'
       b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"hi"}}\n\n'
       b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":300}}\n\n')


async def sse_body():
    for part in SSE.split(b"\n\n"):
        if part:
            yield part + b"\n\n"


def sse_upstream(request: httpx.Request) -> httpx.Response:
    # content= with an async iterator keeps the mock response streamable.
    return httpx.Response(200, content=sse_body(), headers={"content-type": "text/event-stream"})


async def test_streaming_passes_through_and_accounts_usage(client, monkeypatch):
    await sign_in(client)
    raw = await make_key(client)
    from app import http as broker_http
    monkeypatch.setattr(broker_http, "_client", httpx.AsyncClient(transport=httpx.MockTransport(sse_upstream)))
    async with client.stream("POST", "/v1/messages", headers={"authorization": f"Bearer {raw}"},
                             json={"model": "claude-opus-5-5", "stream": True,
                                   "messages": [{"role": "user", "content": "hi"}]}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        body = b"".join([chunk async for chunk in r.aiter_raw()])
    assert body == SSE
    st = registry.by_hash[hash_key(raw)]
    assert st.day_tokens == 500  # 200 in + 300 out, read from the stream
    assert st.month_cost == pytest.approx((200 * 4.0 + 300 * 20.0) / 1e6)


async def test_risk_ladder_notifies_the_owner_by_webhook(client, monkeypatch):
    """A key that crosses a rung posts to the configured webhook."""
    import asyncio

    from app.engine.state import runtime

    await sign_in(client)
    raw = await make_key(client, allowed_models="claude-opus-5-5", rpm_limit="1000")
    posted = []

    def hook(request: httpx.Request) -> httpx.Response:
        if request.url.host == "hooks.test":
            posted.append(httpx.Response(200, json={}).json() or request.read())
            return httpx.Response(200)
        return fake_upstream(request)

    from app import http as broker_http
    monkeypatch.setattr(broker_http, "_client", httpx.AsyncClient(transport=httpx.MockTransport(hook)))
    runtime.webhook_url = "https://hooks.test/broker"
    try:
        # Three disallowed-model requests (12 points each) cross the watch threshold at 15.
        for _ in range(3):
            await client.post("/v1/messages", headers={"authorization": f"Bearer {raw}"},
                              json={"model": "gpt-4o", "messages": []})
        await asyncio.sleep(0)
        st = registry.by_hash[hash_key(raw)]
        assert st.status in {"watch", "throttled"}
        assert posted, "expected a webhook call on the status change"
    finally:
        runtime.webhook_url = ""
