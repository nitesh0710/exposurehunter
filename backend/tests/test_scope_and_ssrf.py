import ipaddress
from datetime import date, timedelta

import pytest

from app.models import AuthorizationBasis, AuthorizationStatus, Role
from app.scanners.safe_http import BlockedDestination, SafeFetcher, is_public_address, resolve_public
from app.scanners.scope import ScopeError, ScopeGuard, normalize_domain, scope_problems
from tests import synthetic
from tests.conftest import DNS_OVERRIDES, login, make_domain, make_user, needs_servers


# ------------------------------------------------------------------ domain normalization
@pytest.mark.parametrize("raw,expected", [
    ("https://Shop.Example.com/path?x=1", "shop.example.com"),
    ("example.com.", "example.com"),
    ("http://example.com:8080", "example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
])
def test_normalize_ok(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["127.0.0.1", "http://10.0.0.1/", "[::1]", "*.example.com", "user:pw@example.com", "localhost",
                                 "-bad.example", "example", "a..b.com"])
def test_normalize_rejects(raw):
    with pytest.raises(ScopeError):
        normalize_domain(raw)


# ------------------------------------------------------------------ authorization checks
def test_scope_problems(db):
    d = make_domain(db, "scope1.example", methods=("passive_http",))
    assert scope_problems(d, "passive_http") == []
    assert any("not permitted" in p for p in scope_problems(d, "tls_inspection"))
    d.authorization_status = AuthorizationStatus.pending
    assert any("pending" in p for p in scope_problems(d, "passive_http"))
    d.authorization_status = AuthorizationStatus.authorized
    d.expiration_date = date.today() - timedelta(days=1)
    assert any("expired" in p for p in scope_problems(d, "passive_http"))
    d.expiration_date = date.today() + timedelta(days=5)
    d.authorization_reference = ""
    assert any("reference" in p for p in scope_problems(d, "passive_http"))


def test_browser_requires_owner_authorization(db):
    d = make_domain(db, "vdp.example", methods=("passive_http", "browser_inspection"), basis=AuthorizationBasis.vdp_or_bug_bounty)
    assert any("browser inspection requires" in p for p in scope_problems(d, "browser_inspection"))


def test_guard_subdomains():
    g = ScopeGuard({"example.com": False, "corp.example": True})
    assert g.host_in_scope("example.com") and not g.host_in_scope("www.example.com")
    assert g.host_in_scope("a.b.corp.example") and not g.host_in_scope("evilcorp.example")
    assert not g.host_in_scope(None)


def test_unauthorized_domain_cannot_be_scanned_via_api(client, db, monkeypatch):
    monkeypatch.setattr("app.api.routes_scope.enqueue_assessment", lambda _id: None)
    make_user(db, "scoper@test.example", Role.analyst)
    login(client, "scoper@test.example")
    pending = make_domain(db, "pending.example", status=AuthorizationStatus.pending)
    r = client.post("/api/assessments", json={"domain_ids": [str(pending.id)], "methods": ["passive_http"]})
    assert r.status_code == 403 and "Scope check failed" in r.json()["detail"]
    ok = make_domain(db, "ok.example", methods=("passive_http",))
    r = client.post("/api/assessments", json={"domain_ids": [str(ok.id)], "methods": ["passive_http", "tls_inspection"]})
    assert r.status_code == 403 and "tls_inspection" in r.json()["detail"]
    r = client.post("/api/assessments", json={"domain_ids": [str(ok.id)], "methods": ["passive_http"]})
    assert r.status_code == 201


def test_marking_authorized_requires_evidence(client, db):
    make_user(db, "scoper2@test.example", Role.analyst)
    login(client, "scoper2@test.example")
    org = client.post("/api/organizations", json={"name": "Evidence Org"}).json()
    r = client.post("/api/domains", json={"organization_id": org["id"], "domain": "noevidence.example",
                                          "authorization_status": "authorized", "authorization_basis": "owner_written_authorization"})
    assert r.status_code == 422
    r = client.post("/api/domains", json={"organization_id": org["id"], "domain": "10.1.2.3", "authorization_basis": "own_asset"})
    assert r.status_code == 422


@needs_servers
def test_scope_revoked_after_queue_blocks_run(db):
    from sqlalchemy import select

    from app.models import AuthorizedDomain
    from app.services.scan_service import create_assessment, run_assessment

    d = db.scalar(select(AuthorizedDomain).where(AuthorizedDomain.domain == "shop.synthetic.test")) or make_domain(db, "shop.synthetic.test")
    a = create_assessment(db, [d], ["passive_http"])
    db.commit()
    d.authorization_status = AuthorizationStatus.revoked
    db.commit()
    synthetic.RECORDER.requests.clear()
    try:
        a = run_assessment(db, a.id)
        assert a.status.value == "blocked"
        assert synthetic.RECORDER.requests == []  # nothing was contacted
    finally:
        d.authorization_status = AuthorizationStatus.authorized
        db.commit()


# ------------------------------------------------------------------ SSRF
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "100.100.100.200",
                                "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "fd00:ec2::254"])
def test_non_public_addresses_rejected(ip):
    assert not is_public_address(ipaddress.ip_address(ip))


def test_public_address_accepted():
    assert is_public_address(ipaddress.ip_address("93.184.216.34"))


def test_resolve_public_blocks_private_and_literals():
    DNS_OVERRIDES["intranet.example"] = ["10.0.0.7"]
    DNS_OVERRIDES["mixed.example"] = ["93.184.216.34", "127.0.0.1"]
    with pytest.raises(BlockedDestination):
        resolve_public("intranet.example", 443)
    with pytest.raises(BlockedDestination):
        resolve_public("mixed.example", 443)  # any private answer blocks
    with pytest.raises(BlockedDestination):
        resolve_public("127.0.0.1", 80)


def test_fetcher_refuses_out_of_scope_and_dangerous_urls():
    g = ScopeGuard({"intranet.example": False})
    DNS_OVERRIDES["intranet.example"] = ["10.0.0.7"]
    with SafeFetcher(g) as f:
        for url in ["http://other.example/", "file:///etc/passwd", "gopher://intranet.example/", "https://u:p@intranet.example/",
                    "http://intranet.example:8080/", "http://169.254.169.254/latest/meta-data/"]:
            r = f.fetch(url)
            assert r.blocked and r.status is None, url
        r = f.fetch("http://intranet.example/")  # in scope by name but resolves to a private IP
        assert r.blocked and "non-public" in r.error
        with pytest.raises(BlockedDestination):
            f.fetch("http://intranet.example/", method="POST")
        with pytest.raises(BlockedDestination):
            f.fetch("http://intranet.example/", extra_headers={"Authorization": "Bearer x"})


def test_dns_rebinding_revalidated_at_connect(monkeypatch):
    """The check happens inside connect_tcp, so a name that resolves publicly at check time and
    privately at connect time is still refused, and the socket only ever targets the validated IP."""
    from app.scanners import safe_http

    calls = {"n": 0}

    def flip(host, port):
        calls["n"] += 1
        raise BlockedDestination("rebinding.example resolves to non-public address(es): 127.0.0.1")

    monkeypatch.setattr(safe_http, "resolve_public", flip)
    with SafeFetcher(ScopeGuard({"rebinding.example": False})) as f:
        r = f.fetch("http://rebinding.example/")
    assert r.blocked and calls["n"] >= 1


# ------------------------------------------------------------------ redirects
@needs_servers
def test_redirects_never_leave_scope():
    g = ScopeGuard({"shop.synthetic.test": False})
    synthetic.RECORDER.requests.clear()
    with SafeFetcher(g) as f:
        r = f.fetch("http://shop.synthetic.test/go")
        assert r.blocked and "outside the authorized scope" in r.error and r.status == 302
        r = f.fetch("http://shop.synthetic.test/meta")
        assert r.blocked and r.status == 302
        r = f.fetch("http://shop.synthetic.test/inscope-redirect")
        assert r.status == 200 and r.final_url.endswith("/contact.html")
        r = f.fetch("http://shop.synthetic.test/loop")
        assert r.error == "too many redirects"
    hosts = {x["host"] for x in synthetic.RECORDER.requests}
    assert hosts == {"shop.synthetic.test"}


@needs_servers
def test_response_size_limit(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "scanner_max_response_bytes", 100)
    with SafeFetcher(ScopeGuard({"shop.synthetic.test": False})) as f:
        r = f.fetch("http://shop.synthetic.test/assets/config.js")
    assert r.truncated and len(r.body) == 100
