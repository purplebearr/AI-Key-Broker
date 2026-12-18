"""Runtime configuration, read once from environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _load_secret(data_dir: Path) -> str:
    """BROKER_SECRET from env, else a generated secret persisted in the data dir."""
    env = os.getenv("BROKER_SECRET")
    if env:
        return env
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "secret.key"
    if path.exists():
        return path.read_text().strip()
    value = secrets.token_urlsafe(48)
    path.write_text(value)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("BROKER_DATA_DIR", "./data")))
    database_url: str = ""
    secret: str = ""
    trust_proxy_headers: bool = field(default_factory=lambda: _bool("TRUST_PROXY_HEADERS", False))
    cookie_secure: bool = field(default_factory=lambda: _bool("COOKIE_SECURE", False))
    admin_username: str | None = field(default_factory=lambda: os.getenv("BROKER_ADMIN_USERNAME"))
    admin_password: str | None = field(default_factory=lambda: os.getenv("BROKER_ADMIN_PASSWORD"))
    learning_days: float = field(default_factory=lambda: float(os.getenv("LEARNING_DAYS", "3")))
    learning_min_requests: int = field(default_factory=lambda: int(os.getenv("LEARNING_MIN_REQUESTS", "50")))
    purpose_sample_rate: float = field(default_factory=lambda: float(os.getenv("PURPOSE_SAMPLE_RATE", "0.05")))
    risk_half_life_hours: float = field(default_factory=lambda: float(os.getenv("RISK_HALF_LIFE_HOURS", "12")))
    upstream_timeout: float = field(default_factory=lambda: float(os.getenv("UPSTREAM_TIMEOUT", "600")))
    flush_interval: float = field(default_factory=lambda: float(os.getenv("FLUSH_INTERVAL", "2")))
    max_scan_chars: int = field(default_factory=lambda: int(os.getenv("MAX_SCAN_CHARS", "200000")))

    def __post_init__(self) -> None:
        if not self.database_url:
            default = f"sqlite+aiosqlite:///{(self.data_dir / 'broker.db').resolve()}"
            url = os.getenv("DATABASE_URL", default)
            # Accept plain postgres URLs and route them to asyncpg.
            if url.startswith("postgres://"):
                url = "postgresql+asyncpg://" + url[len("postgres://"):]
            elif url.startswith("postgresql://"):
                url = "postgresql+asyncpg://" + url[len("postgresql://"):]
            self.database_url = url
        if self.database_url.startswith("sqlite"):
            self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.secret:
            self.secret = _load_secret(self.data_dir)

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


settings = Settings()
