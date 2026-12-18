"""Regression tests for how the database URL is assembled from the environment."""
import importlib

import pytest
from sqlalchemy.engine import make_url


def build(monkeypatch, **env) -> str:
    for k in ("DATABASE_URL", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_USER",
              "POSTGRES_PASSWORD", "POSTGRES_DB"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    config = importlib.reload(importlib.import_module("app.config"))
    return config.Settings().database_url


@pytest.mark.parametrize("password", ["plain", "p@ssword", "p@ss:w/rd#1", "has space", "a?b=c"])
def test_password_characters_never_corrupt_the_host(monkeypatch, password):
    url = make_url(build(monkeypatch, POSTGRES_HOST="db", POSTGRES_PASSWORD=password,
                         POSTGRES_USER="broker", POSTGRES_DB="broker"))
    assert url.host == "db"
    assert url.port == 5432
    assert url.database == "broker"
    assert url.password == password  # survives the round trip, decoded


def test_crlf_env_file_does_not_leak_a_carriage_return(monkeypatch):
    url = make_url(build(monkeypatch, POSTGRES_HOST="db\r", POSTGRES_PASSWORD="pw\r",
                         POSTGRES_DB="broker\r"))
    assert url.host == "db"
    assert url.database == "broker"
    assert url.password == "pw"


def test_an_explicit_database_url_still_wins(monkeypatch):
    url = build(monkeypatch, DATABASE_URL="postgresql+asyncpg://u:p@other:6000/x",
                POSTGRES_HOST="db")
    assert url == "postgresql+asyncpg://u:p@other:6000/x"


def test_plain_postgres_urls_are_routed_to_asyncpg(monkeypatch):
    assert build(monkeypatch, DATABASE_URL="postgres://u:p@h/db").startswith("postgresql+asyncpg://")
    assert build(monkeypatch, DATABASE_URL="postgresql://u:p@h/db").startswith("postgresql+asyncpg://")


def test_falls_back_to_sqlite_without_postgres_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("BROKER_DATA_DIR", str(tmp_path))
    assert build(monkeypatch).startswith("sqlite+aiosqlite:///")
