from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from fastapi import Depends, Header, HTTPException, Query, Request
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import decode_access_token
from .config import settings
from .db import ApiRateLimit, get_db
from .schemas import CurrentUser
from .utils import ensure_tz_compatible, now_utc


def _extract_bearer_token(authorization: str) -> str:
    if not authorization:
        return ""
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def get_current_user(
    request: Request,
    authorization: str = Header(default=""),
    token: Optional[str] = Query(default=None),
) -> CurrentUser:
    if not settings.auth_required:
        return CurrentUser(username="anonymous", role="admin")

    raw_token = _extract_bearer_token(authorization) or token
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing bearer token")

    try:
        payload = decode_access_token(raw_token)
        username = str(payload.get("sub", ""))
        role = str(payload.get("role", "viewer")).lower()
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return CurrentUser(username=username, role=role)
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


def enforce_rate_limit(request: Request, db: Session = Depends(get_db)) -> None:
    client_ip = request.client.host if request.client else "unknown"
    key = f"{client_ip}:{request.url.path}"

    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=1)

    row = db.execute(select(ApiRateLimit).where(ApiRateLimit.key == key)).scalars().first()
    if row is None:
        db.add(ApiRateLimit(key=key, window_start=now, count=1))
        db.commit()
        return

    db_window_start, comparable_window_start = ensure_tz_compatible(row.window_start, window_start)

    if db_window_start < comparable_window_start:
        row.window_start = now
        row.count = 1
        db.commit()
        return

    if row.count >= settings.rate_limit_per_minute:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    row.count += 1
    db.commit()


def require_role(allowed_roles: list[str]) -> Callable[..., None]:
    def _verify_role(current_user: CurrentUser = Depends(get_current_user)) -> None:
        if not settings.enforce_roles:
            return
        if current_user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Insufficient role privileges")

    return _verify_role
