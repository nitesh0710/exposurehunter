import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api import (
    routes_admin, routes_auth, routes_crm, routes_dashboard, routes_data, routes_monitoring, routes_reports, routes_scope,
    routes_users,
)
from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import session_scope
from app.core.security import hash_password, validate_password_strength
from app.models import Role, SecretRule, Severity, User
from app.scanners.secrets.rules import BUILTIN_RULES
from app.services.audit import audit

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("exposurehunter")
settings = get_settings()

@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed()
    yield


app = FastAPI(title="ExposureHunter API", version="1.0.0", docs_url="/api/docs" if not settings.is_production else None,
              redoc_url=None, openapi_url="/api/openapi.json" if not settings.is_production else None, lifespan=lifespan)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    ip = request.client.host if request.client else "unknown"
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        if not ratelimit.hit(f"api:{ip}", settings.api_rate_limit_per_minute):
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Cache-Control", "no-store")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return resp


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    msgs = []
    for e in exc.errors():
        loc = ".".join(str(x) for x in e.get("loc", []) if x not in ("body", "query"))
        msgs.append(f"{loc}: {e.get('msg')}" if loc else e.get("msg"))
    return JSONResponse({"detail": "; ".join(msgs)}, status_code=422)


for r in (routes_auth, routes_users, routes_scope, routes_data, routes_reports, routes_crm, routes_monitoring, routes_admin,
          routes_dashboard):
    app.include_router(r.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


def seed() -> None:
    with session_scope() as db:
        existing = {r.rule_id for r in db.scalars(select(SecretRule)).all()}
        for r in BUILTIN_RULES:
            if r["rule_id"] not in existing:
                db.add(SecretRule(**{**r, "severity": Severity(r["severity"])}, builtin=True))
        if db.scalar(select(User).limit(1)) is None and settings.bootstrap_admin_email and settings.bootstrap_admin_password:
            if err := validate_password_strength(settings.bootstrap_admin_password):
                log.error("BOOTSTRAP_ADMIN_PASSWORD rejected: %s", err)
                return
            u = User(email=settings.bootstrap_admin_email.lower(), full_name="Administrator",
                     password_hash=hash_password(settings.bootstrap_admin_password), role=Role.admin)
            db.add(u)
            db.flush()
            audit(db, "user.bootstrap_admin", u, "user", u.id, {"email": u.email})
            log.info("Created bootstrap admin %s", u.email)

