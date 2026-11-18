from app.models import Role
from tests.conftest import login, make_user


def test_login_logout_and_me(client, db):
    make_user(db, "a1@test.example", Role.admin)
    r = login(client, "a1@test.example")
    assert r.json()["role"] == "admin"
    assert "httponly" in r.headers["set-cookie"].lower()
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 204
    client.headers.pop("x-csrf-token", None)
    assert client.get("/api/auth/me").status_code == 401


def test_wrong_password_and_lockout(client, db):
    make_user(db, "lock@test.example")
    for _ in range(5):
        assert client.post("/api/auth/login", json={"email": "lock@test.example", "password": "wrong-password-1A!"}).status_code == 401
    r = client.post("/api/auth/login", json={"email": "lock@test.example", "password": "Correct-Horse-9-Battery"})
    assert r.status_code == 423  # locked even with the right password


def test_unknown_user_same_error(client):
    r = client.post("/api/auth/login", json={"email": "nobody@test.example", "password": "whatever-1A!"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


def test_csrf_required_for_unsafe_methods(client, db):
    make_user(db, "csrf@test.example")
    login(client, "csrf@test.example")
    token = client.headers.pop("x-csrf-token")
    assert client.post("/api/organizations", json={"name": "X"}).status_code == 403
    assert client.post("/api/organizations", json={"name": "X"}, headers={"x-csrf-token": "forged"}).status_code == 403
    assert client.post("/api/organizations", json={"name": "X"}, headers={"x-csrf-token": token}).status_code == 201


def test_rbac_viewer_is_read_only(client, db):
    make_user(db, "viewer@test.example", Role.viewer)
    login(client, "viewer@test.example")
    assert client.get("/api/organizations").status_code == 200
    assert client.post("/api/organizations", json={"name": "Nope"}).status_code == 403
    assert client.get("/api/users").status_code == 403
    assert client.get("/api/audit-logs").status_code == 403


def test_analyst_cannot_manage_users_or_rules(client, db):
    make_user(db, "analyst@test.example", Role.analyst)
    login(client, "analyst@test.example")
    assert client.post("/api/users", json={"email": "x@test.example", "password": "Abcdefgh-1234", "role": "admin"}).status_code == 403
    assert client.post("/api/settings/rules", json={"rule_id": "abc", "name": "abc", "category": "x", "pattern": "abcd"}).status_code == 403


def test_password_strength_enforced(client, db):
    make_user(db, "admin2@test.example", Role.admin)
    login(client, "admin2@test.example")
    r = client.post("/api/users", json={"email": "weak@test.example", "password": "alllowercase", "role": "viewer"})
    assert r.status_code in (400, 422)


def test_password_hash_is_argon2(db):
    u = make_user(db, "hash@test.example")
    assert u.password_hash.startswith("$argon2id$")
    assert "Correct-Horse" not in u.password_hash


def test_login_rate_limit(client, db, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "login_rate_limit_per_minute", 3)
    codes = [client.post("/api/auth/login", json={"email": "rl@test.example", "password": "x-Abc-12345"}).status_code for _ in range(5)]
    assert 429 in codes
