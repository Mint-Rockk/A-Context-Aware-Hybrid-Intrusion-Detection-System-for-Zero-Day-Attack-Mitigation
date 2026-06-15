from __future__ import annotations

from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .db import User

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(username: str, role: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": username,
        "role": role,
        "exp": expire,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    user = db.execute(select(User).where(User.username == username)).scalars().first()
    if not user:
        return None
    if not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def ensure_default_users(db: Session) -> None:
    defaults = [
        (settings.default_admin_user, settings.default_admin_password, "admin"),
        (settings.default_analyst_user, settings.default_analyst_password, "analyst"),
    ]
    changed = False
    for username, password, role in defaults:
        user = db.execute(select(User).where(User.username == username)).scalars().first()
        if user is None:
            db.add(
                User(
                    username=username,
                    password_hash=hash_password(password),
                    role=role,
                    is_active=1,
                )
            )
            changed = True
        else:
            # Keep bootstrap accounts deterministic across restarts/tests.
            updates_needed = False
            try:
                matches = verify_password(password, user.password_hash)
            except Exception:
                matches = False
            if not matches:
                user.password_hash = hash_password(password)
                updates_needed = True
            if user.role != role:
                user.role = role
                updates_needed = True
            if not user.is_active:
                user.is_active = 1
                updates_needed = True
            if updates_needed:
                changed = True
    if changed:
        db.commit()
