"""Session-cookie authentication for the admin UI."""
from __future__ import annotations

import time

from fastapi import HTTPException, Request, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import func, select

from .config import settings
from .db import SessionLocal, User
from .security import hash_password, verify_password

COOKIE = "broker_session"
MAX_AGE = 12 * 3600
_serializer = URLSafeTimedSerializer(settings.secret, salt="admin-session")


def issue(username: str) -> str:
    return _serializer.dumps({"u": username, "t": int(time.time())})


def read(token: str) -> str | None:
    try:
        data = _serializer.loads(token, max_age=MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    return data.get("u")


def current_user(request: Request) -> str:
    token = request.cookies.get(COOKIE)
    user = read(token) if token else None
    if not user:
        raise HTTPException(status.HTTP_303_SEE_OTHER, headers={"location": "/login"})
    return user


async def authenticate(username: str, password: str) -> bool:
    async with SessionLocal() as s:
        user = (await s.execute(select(User).where(User.username == username))).scalar_one_or_none()
    return bool(user) and verify_password(password, user.password_hash)


async def ensure_admin() -> tuple[str, str] | None:
    """Create the first admin if there is none. Returns (username, generated_password) if generated."""
    import secrets

    async with SessionLocal() as s:
        count = (await s.execute(select(func.count()).select_from(User))).scalar_one()
        if count:
            return None
        username = settings.admin_username or "admin"
        password = settings.admin_password
        generated = None
        if not password:
            password = secrets.token_urlsafe(12)
            generated = password
        s.add(User(username=username, password_hash=hash_password(password)))
        await s.commit()
    return (username, generated) if generated else None


async def set_password(username: str, password: str) -> None:
    async with SessionLocal() as s:
        user = (await s.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if user:
            user.password_hash = hash_password(password)
            await s.commit()
