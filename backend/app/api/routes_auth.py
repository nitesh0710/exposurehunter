from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import client_ip, current_session, current_user
from app.core.security import hash_password, needs_rehash, new_token, token_hash, validate_password_strength, verify_password
from app.models import User, UserSession
from app.schemas.common import LoginIn, PasswordChange, UserOut
from app.services.audit import audit

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Equalize timing between unknown users and wrong passwords.
_DUMMY_HASH = hash_password("timing-equalizer-not-a-real-password")


def _set_cookies(resp: Response, token: str, csrf: str, max_age: int) -> None:
    s = get_settings()
    resp.set_cookie(s.session_cookie_name, token, max_age=max_age, httponly=True, secure=s.cookie_secure,
                    samesite="lax", path="/")
    # Readable by the frontend so it can echo it in X-CSRF-Token.
    resp.set_cookie(s.csrf_cookie_name, csrf, max_age=max_age, httponly=False, secure=s.cookie_secure,
                    samesite="lax", path="/")


@router.post("/login", response_model=UserOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    ip = client_ip(request) or "unknown"
    email = body.email.lower()
    if not ratelimit.hit(f"login:ip:{ip}", s.login_rate_limit_per_minute) or not ratelimit.hit(
        f"login:email:{email}", s.login_rate_limit_per_minute
    ):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts. Try again in a minute.")

    user = db.scalar(select(User).where(User.email == email))
    now = datetime.now(timezone.utc)
    if user and user.locked_until and user.locked_until > now:
        audit(db, "auth.login_locked", user, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked after repeated failures.")

    ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if not user or not ok or not user.is_active:
        if user:
            user.failed_logins += 1
            if user.failed_logins >= s.login_max_failures:
                user.locked_until = now + timedelta(minutes=s.login_lockout_minutes)
                user.failed_logins = 0
            audit(db, "auth.login_failed", user, ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    token, csrf = new_token(), new_token()
    ttl = timedelta(hours=s.session_ttl_hours)
    db.add(UserSession(user_id=user.id, token_hash=token_hash(token), csrf_token=csrf, expires_at=now + ttl,
                       ip_address=ip, user_agent=(request.headers.get("user-agent") or "")[:400]))
    audit(db, "auth.login", user, ip=ip)
    db.commit()
    _set_cookies(response, token, csrf, int(ttl.total_seconds()))
    return user


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, sess: UserSession = Depends(current_session), db: Session = Depends(get_db)):
    sess.revoked = True
    audit(db, "auth.logout", sess.user, ip=client_ip(request))
    db.commit()
    s = get_settings()
    response.delete_cookie(s.session_cookie_name, path="/")
    response.delete_cookie(s.csrf_cookie_name, path="/")
    response.status_code = 204
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


@router.post("/change-password", status_code=204)
def change_password(body: PasswordChange, request: Request, sess: UserSession = Depends(current_session),
                    db: Session = Depends(get_db)):
    user = sess.user
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    if err := validate_password_strength(body.new_password):
        raise HTTPException(400, err)
    user.password_hash = hash_password(body.new_password)
    # Revoke all other sessions.
    for other in user.sessions:
        if other.id != sess.id:
            other.revoked = True
    audit(db, "auth.password_changed", user, ip=client_ip(request))
    db.commit()
    return Response(status_code=204)
