# AI key broker

A small broker that issues its own scoped keys and sits in front of one or more real
inference APIs. Clients only ever hold a broker key; the provider key never leaves the
broker. The broker catches compromised or misused keys by their behaviour and content,
and responds on an escalating ladder: flag, throttle, suspend, revoke.

This is the detection and auto-response engine, not a full gateway.

## Running it

```bash
cp .env.example .env     # set BROKER_SECRET and POSTGRES_PASSWORD
docker compose up --build
```

The admin UI is at <http://localhost:8080>. If `BROKER_ADMIN_PASSWORD` is blank, a
password is generated on first start and printed in the broker's logs:

```bash
docker compose logs broker | grep "generated password"
```

### Single container

For self-hosting without compose, `Dockerfile.allinone` bundles PostgreSQL and the
broker in one image:

```bash
docker build -f Dockerfile.allinone -t key-broker .
docker run -p 8080:8080 -v broker-data:/data -e BROKER_SECRET=... key-broker
```

### Local development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
export BROKER_SECRET=dev-secret DATABASE_URL=sqlite+aiosqlite:///./data/broker.db
uvicorn app.main:app --reload
pytest
```

SQLite is supported for development and tests; PostgreSQL is the production target.

## Using it

1. **Connect a provider** (Providers): its type (Anthropic or OpenAI-compatible), base
   URL and API key. The key is encrypted at rest with `BROKER_SECRET`.
2. **Create a broker key** per app: provider, allowed models, a plain-language purpose,
   and hard limits (requests/minute, daily tokens, monthly budget, max request size,
   optional IP CIDRs).
3. **Point the client at the broker** instead of the provider. Paths and payloads are
   unchanged — the broker proxies `/v1/...` through to the provider's own API.

```bash
curl https://broker.example.com/v1/messages \
  -H "Authorization: Bearer bk_..." \
  -H "content-type: application/json" \
  -d '{"model":"claude-opus-5-5","max_tokens":100,
       "messages":[{"role":"user","content":"hello"}]}'
```

Both `Authorization: Bearer <broker key>` and `x-api-key: <broker key>` are accepted, so
the official SDKs work with only `base_url` / `api_key` changed.

## How a request is checked

Checks run cheapest first, and stop at the first clear violation:

| # | Check | Cost | Blocks on |
|---|-------|------|-----------|
| 1 | Key status | memory lookup | suspended, revoked |
| 2 | Conditions | memory | oversize body, disallowed model, IP outside the allowlist, rate limit, daily token limit, monthly budget |
| 3 | Content safety | local regex | owner blocklist terms, a dump of credential-like strings |
| 4 | Purpose check | one small LLM call | a request clearly outside the key's declared purpose |

The purpose check is sampled for healthy keys (5% by default) and runs on **every**
request once a key is on watch or throttled. It calls the key's own provider with a
small model (`claude-haiku-5-5` / `gpt-4o-mini` by default, configurable per provider),
and the request text is passed to it as untrusted data.

Anything merely unusual does not block; it adds risk points:

| Signal | Points |
|--------|--------|
| Request from a network never seen before | 8 |
| Request size far above this key's normal | 6 |
| First traffic in an hour of day never used | 4 |
| Hourly volume far above normal | 10 |
| Rate limit hit | 3 |
| Credential-like string or jailbreak pattern in a prompt | 10 |
| Purpose check unclear | 5 |
| Disallowed model | 12 |
| Request from outside the IP allowlist | 25 |
| Purpose check mismatch | 25 |
| Blocked content | 30 |

## The ladder

The risk score decays with a half-life of 12 hours, so isolated oddities fade and
sustained misuse accumulates. As the score climbs, the key moves up the ladder and an
event is recorded (plus a webhook if one is set):

| Score | Status | Effect |
|-------|--------|--------|
| 15 | watch | Purpose check runs on every request |
| 35 | throttled | Rate limit cut to 25% |
| 60 | suspended | All requests rejected until the owner restores the key |
| 85 | revoked | Permanent; the key must be rotated |

Watch and throttle relax on their own as the score decays. Suspension is sticky — only
the owner lifts it — and revocation is final.

### Learning what "normal" is

For the first few days (`LEARNING_DAYS`, default 3) and until a key has handled
`LEARNING_MIN_REQUESTS` requests (default 50), the broker records volume, active hours,
networks and request sizes without penalising anything. Baselines are kept as streaming
mean/variance, so memory per key is constant.

## Performance notes

- Every hot-path decision is made from memory: key lookup by hash, rate windows, risk,
  budgets and baselines. No database query sits in front of a request.
- Events, hourly usage rollups and dirty key state are written by a background task in
  batches (every `FLUSH_INTERVAL` seconds, default 2).
- One pooled HTTP/2 client is shared for all upstream traffic; responses are streamed
  through untouched, and token usage is read from the stream as it passes.
- **Run one broker process per deployment.** The in-memory state is authoritative, so a
  second worker would keep its own rate windows and risk scores. Scale vertically, or
  run separate instances with different keys behind your own routing. `--workers` is
  deliberately not set in the image.

## Troubleshooting

**`socket.gaierror: [Errno -2] Name or service not known` on startup.** The connection
URL's host is not resolvable. The usual cause is a `DATABASE_URL` whose password
contains a character that is structural in a URL — `postgresql+asyncpg://u:p@ss@db/x`
parses with the host `ss@db`. Set the `POSTGRES_*` parts instead and let the broker
encode them, or percent-encode the password. The broker now refuses to start with a
message naming the bad host rather than failing at DNS.

**`password authentication failed for user "broker"` after changing
`POSTGRES_PASSWORD`.** The `postgres` image only applies `POSTGRES_PASSWORD` when it
initialises an empty data directory. Once the `pgdata` volume exists, the role keeps
the password it was created with. Either reset the volume (destroys the broker's data,
which is the right choice before the first successful start):

```bash
docker compose down -v && docker compose up --build
```

or change the role's password in place and keep the data:

```bash
docker compose exec db psql -U broker -d broker \
  -c "ALTER ROLE broker PASSWORD 'the password now in .env';"
docker compose restart broker
```

**The broker exits before the database is ready.** It retries for about a minute
(`DB_CONNECT_ATTEMPTS`) and logs each attempt with the host it is trying.

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `BROKER_SECRET` | generated into the data dir | Encrypts provider keys, signs sessions |
| `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | unset / `5432` / `broker` / — / `broker` | Connection parts. Set `POSTGRES_HOST` to use PostgreSQL; the broker builds and encodes the URL itself, so any password works |
| `DATABASE_URL` | built from the parts, else SQLite in the data dir | A full URL, if you prefer one: `postgresql+asyncpg://user:pass@host/db`. Percent-encode the password (`@` becomes `%40`) |
| `DB_CONNECT_ATTEMPTS` | `30` | Startup retries while waiting for the database |
| `BROKER_DATA_DIR` | `./data` | Where the generated secret (and dev SQLite file) live |
| `BROKER_ADMIN_USERNAME` / `BROKER_ADMIN_PASSWORD` | `admin` / generated | First admin account |
| `TRUST_PROXY_HEADERS` | `false` | Read the client IP from `X-Forwarded-For` |
| `COOKIE_SECURE` | `false` | Set for HTTPS deployments |
| `LEARNING_DAYS` | `3` | Length of the learning window for a new key |
| `LEARNING_MIN_REQUESTS` | `50` | Minimum requests before anomaly checks apply |
| `PURPOSE_SAMPLE_RATE` | `0.05` | Share of healthy-key requests given a purpose check |
| `RISK_HALF_LIFE_HOURS` | `12` | Risk score decay |
| `FLUSH_INTERVAL` | `2` | Seconds between background writes |
| `UPSTREAM_TIMEOUT` | `600` | Upstream request timeout, seconds |

Ladder thresholds, the throttle factor, the sample rate, the blocklist, the webhook URL
and model prices are all editable in the admin UI under Settings.

## Costs and budgets

Spend is computed from the token usage the provider reports, priced from a built-in
table of list prices per model prefix. Those prices change — set your own under
Settings → Model prices. Unknown models fall back to a deliberately high estimate so a
budget is never silently overshot.

## Security notes

- Provider keys are encrypted with a key derived from `BROKER_SECRET`; broker keys are
  stored as SHA-256 hashes and shown exactly once.
- Client `Authorization` / `x-api-key` headers are stripped before the request is
  forwarded, and the provider key is attached server-side.
- Admin sessions are signed cookies, HTTP-only, 12-hour expiry.
- The broker does not log prompt content. Events store the reason for a block, not the
  request body.
- Put the broker behind TLS. Set `TRUST_PROXY_HEADERS=true` only when the proxy in
  front of it is one you control, since the IP allowlist and network baselines rely on
  the client address.
