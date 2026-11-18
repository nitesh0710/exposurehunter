"""Test configuration. Requires a PostgreSQL database (TEST_DATABASE_URL) and permission to bind
loopback ports 80/443 on 127.0.0.2/127.0.0.3 (root, or run inside the backend container)."""
import os
import socket
import tempfile
from datetime import date, timedelta

from cryptography.fernet import Fernet

os.environ.update({
    "ENVIRONMENT": "test",
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL",
                                   "postgresql+psycopg://exposurehunter:devpassword@127.0.0.1:55432/exposurehunter_test"),
    "REDIS_URL": os.environ.get("TEST_REDIS_URL", "redis://127.0.0.1:1/0"),  # unreachable -> in-process limiter
    "SECRET_KEY": "test-secret-key-" + "x" * 40,
    "ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "COOKIE_SECURE": "false",
    "SCANNER_PRIVATE_ALLOWLIST": "shop.synthetic.test,secure.synthetic.test,expired.synthetic.test",
    "SCANNER_DEFAULT_REQUESTS_PER_MINUTE": "6000",
    "SCANNER_CA_BUNDLE": "",
    "REPORTS_DIR": tempfile.mkdtemp(prefix="eh-reports-"),
    "SCREENSHOTS_DIR": tempfile.mkdtemp(prefix="eh-shots-"),
    "BOOTSTRAP_ADMIN_EMAIL": "",
    "LOGIN_RATE_LIMIT_PER_MINUTE": "1000",
    "API_RATE_LIMIT_PER_MINUTE": "100000",
})

import pytest  # noqa: E402

from tests import synthetic  # noqa: E402

# Map synthetic hostnames to loopback test servers; everything else resolves normally.
_real_getaddrinfo = socket.getaddrinfo
DNS_OVERRIDES: dict[str, list[str]] = {}


def fake_getaddrinfo(host, port, *a, **k):
    h = (host or "").lower() if isinstance(host, str) else host
    if h in DNS_OVERRIDES:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0)) for ip in DNS_OVERRIDES[h]]
    if h in synthetic.HOSTS:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (synthetic.HOSTS[h], port or 0))]
    return _real_getaddrinfo(host, port, *a, **k)


socket.getaddrinfo = fake_getaddrinfo

try:
    _SERVERS = synthetic.start_servers()
    SERVERS_OK = True
except OSError as e:  # pragma: no cover
    SERVERS_OK = False
    SERVER_ERROR = str(e)

from sqlalchemy import text  # noqa: E402

from app.core.db import SessionLocal, engine  # noqa: E402
from app.models import (  # noqa: E402
    AuthorizationBasis, AuthorizationStatus, AuthorizedDomain, Base, Organization, Role, User,
)


@pytest.fixture(scope="session", autouse=True)
def schema():
    with engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    Base.metadata.create_all(engine)
    from app.main import seed

    seed()
    yield


@pytest.fixture
def db():
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _reset_limits():
    from app.core import ratelimit

    ratelimit.reset_local()
    DNS_OVERRIDES.clear()
    yield


needs_servers = pytest.mark.skipif(not SERVERS_OK, reason="cannot bind loopback ports 80/443 for synthetic sites")


def make_domain(db, name, methods=("passive_http", "tls_inspection", "monitoring"), status=AuthorizationStatus.authorized,
                basis=AuthorizationBasis.own_asset, expires_in=30, reference="TEST-REF", org=None, include_subdomains=False):
    org = org or Organization(name=f"Org {name}")
    db.add(org)
    db.flush()
    d = AuthorizedDomain(organization_id=org.id, domain=name, authorization_status=status, authorization_basis=basis,
                         authorized_by="Test", authorization_reference=reference, authorization_date=date.today() - timedelta(days=1),
                         expiration_date=date.today() + timedelta(days=expires_in), permitted_methods=list(methods),
                         max_requests_per_minute=120, include_subdomains=include_subdomains)
    db.add(d)
    db.commit()
    return d


def make_user(db, email, role=Role.analyst, password="Correct-Horse-9-Battery"):
    from app.core.security import hash_password

    u = User(email=email, full_name=email.split("@")[0], password_hash=hash_password(password), role=role)
    db.add(u)
    db.commit()
    return u


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


def login(client, email, password="Correct-Horse-9-Battery"):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    client.headers["x-csrf-token"] = client.cookies.get("eh_csrf")
    return r
