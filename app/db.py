"""Database models and engine. PostgreSQL (asyncpg) in production; SQLite works for dev/tests."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
from typing import Any

from sqlalchemy import (
    JSON, BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func, Index,
)
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .config import settings

log = logging.getLogger("broker.db")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Provider(Base):
    __tablename__ = "providers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(20))  # "openai" | "anthropic"
    base_url: Mapped[str] = mapped_column(String(500))
    api_key_enc: Mapped[str] = mapped_column(Text)
    judge_model: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BrokerKey(Base):
    __tablename__ = "broker_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(20))
    provider_id: Mapped[int] = mapped_column(ForeignKey("providers.id", ondelete="RESTRICT"))
    allowed_models: Mapped[list[Any]] = mapped_column(JSON, default=list)
    purpose: Mapped[str] = mapped_column(Text, default="")
    rpm_limit: Mapped[int] = mapped_column(Integer, default=60)
    daily_token_limit: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    monthly_budget_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_request_kb: Mapped[int] = mapped_column(Integer, default=256)
    ip_allowlist: Mapped[list[Any]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="active")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    learning_until: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    baseline: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    key_id: Mapped[int | None] = mapped_column(ForeignKey("broker_keys.id", ondelete="CASCADE"), nullable=True)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(20))  # block | flag | status | admin
    code: Mapped[str] = mapped_column(String(50))
    message: Mapped[str] = mapped_column(Text)
    points: Mapped[float] = mapped_column(Float, default=0.0)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    __table_args__ = (Index("ix_events_key_ts", "key_id", "ts"), Index("ix_events_ts", "ts"))


class UsageHour(Base):
    __tablename__ = "usage_hours"
    key_id: Mapped[int] = mapped_column(ForeignKey("broker_keys.id", ondelete="CASCADE"), primary_key=True)
    hour: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    blocked: Mapped[int] = mapped_column(Integer, default=0)
    input_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    output_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


def _engine_kwargs() -> dict[str, Any]:
    if settings.is_sqlite:
        return {}
    return {"pool_size": 10, "max_overflow": 20, "pool_pre_ping": True}


def _check_url(url: str) -> None:
    """Catch the classic misconfiguration: an unencoded @ or / in the password.

    'postgresql+asyncpg://user:p@ss@db/broker' parses with host 'ss@db', which fails
    DNS resolution with a bare 'Name or service not known' far from its cause.
    """
    if url.startswith("sqlite"):
        return
    host = make_url(url).host or ""
    if "@" in host or "/" in host:
        raise RuntimeError(
            f"DATABASE_URL parsed to the host {host!r}, which is not a hostname. The password "
            f"most likely contains a character that is structural in a URL (@ : / # ?). Either "
            f"percent-encode it (@ becomes %40) or set POSTGRES_HOST, POSTGRES_USER, "
            f"POSTGRES_PASSWORD and POSTGRES_DB instead and let the broker build the URL."
        )


_check_url(settings.database_url)
engine = create_async_engine(settings.database_url, **_engine_kwargs())
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def dispose_db() -> None:
    """Drop pooled connections. Called on shutdown so no connection outlives the loop."""
    await engine.dispose()


def _target() -> str:
    """Where we are connecting, with the password removed, for log messages."""
    url = engine.url
    return url.render_as_string(hide_password=True)


async def init_db() -> None:
    """Create the schema, waiting for the database to accept connections.

    A database container can be reachable a moment before the broker starts, so a
    connection failure is retried with backoff instead of crash-looping the process.
    """
    attempts = max(1, settings.db_connect_attempts)
    delay = 0.5
    for attempt in range(1, attempts + 1):
        try:
            async with engine.begin() as conn:
                if settings.is_sqlite:
                    await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                await conn.run_sync(Base.metadata.create_all)
            return
        except Exception as exc:
            if attempt == attempts:
                raise RuntimeError(
                    f"Could not connect to the database at {_target()} after {attempts} attempts: "
                    f"{type(exc).__name__}: {exc}. Check DATABASE_URL (or the POSTGRES_* variables) "
                    f"and that the database is running."
                ) from exc
            log.warning("database at %s not ready (%s: %s); retrying in %.1fs [%d/%d]",
                        _target(), type(exc).__name__, exc, delay, attempt, attempts)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)
