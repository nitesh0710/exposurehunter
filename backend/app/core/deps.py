"""Request dependencies: current user from session cookie, CSRF check, role checks."""
import hmac
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import token_hash
from app.models import Role, User, UserSession

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ROLE_RANK = {Role.viewer: 0, Role.analyst: 1, Role.admin: 2}


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def current_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    s = get_settings()
    token = request.cookies.get(s.session_cookie_name)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in")
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token)))
    now = datetime.now(timezone.utc)
    if not sess or sess.revoked or sess.expires_at < now or not sess.user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    # CSRF: double-submit. Unsafe methods must echo the session's CSRF token in a header.
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent, sess.csrf_token):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")
    return sess


def current_user(sess: UserSession = Depends(current_session)) -> User:
    return sess.user


def require_role(minimum: Role):
    def checker(user: User = Depends(current_user)) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {minimum.value} role")
        return user

    return checker


require_viewer = require_role(Role.viewer)
require_analyst = require_role(Role.analyst)
require_admin = require_role(Role.admin)
