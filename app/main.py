"""Application entrypoint."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import admin, proxy, writer
from .auth import ensure_admin
from .db import dispose_db, init_db
from .engine.registry import registry
from .http import close_client, init_client

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("broker")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    created = await ensure_admin()
    if created:
        log.warning("Created admin user %r with generated password: %s", created[0], created[1])
    init_client()
    await registry.load_all()
    log.info("loaded %d keys, %d providers", len(registry.by_id), len(registry.providers))
    task = asyncio.create_task(writer.run_forever())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        await writer.flush()
        await close_client()
        await dispose_db()


app = FastAPI(title="AI key broker", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(proxy.router)
app.include_router(admin.router)


@app.exception_handler(StarletteHTTPException)
async def redirect_unauthenticated(request, exc: StarletteHTTPException):
    """Send browsers to the login page; keep JSON errors for the proxy paths."""
    location = (exc.headers or {}).get("location")
    if exc.status_code == 303 and location:
        return RedirectResponse(location, status_code=303)
    return proxy.json_response({"error": {"type": "http_error", "message": exc.detail}}, exc.status_code)


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"status": "ok", "keys": len(registry.by_id), "providers": len(registry.providers)}
