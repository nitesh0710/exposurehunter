"""Full scan of the synthetic sites, then reports, CRM and outreach on the results."""
import json
import os

import pytest
from sqlalchemy import select, text

from app.models import (
    APIEndpoint, AuthorizedDomain, CompanyProfile, MonitoringJob, Notification, PipelineStage, PotentialSecret, Prospect, Role,
    SecurityFinding,
)
from app.scanners.tls.inspect import inspect_tls, tls_findings
from app.services import monitoring
from app.services.scan_service import create_assessment, run_assessment
from tests import synthetic
from tests.conftest import login, make_domain, make_user, needs_servers

pytestmark = needs_servers


@pytest.fixture(scope="module")
def scanned():
    from app.core.db import SessionLocal
    from app.models import Organization

    db = SessionLocal()
    org = Organization(name="Synthetic Shop GmbH")
    db.add(org)
    db.flush()
    def get_or_make(name):
        d = db.scalar(select(AuthorizedDomain).where(AuthorizedDomain.domain == name))
        if d is None:
            return make_domain(db, name, methods=("passive_http", "tls_inspection", "monitoring"), org=org)
        d.organization_id = org.id
        d.permitted_methods = ["passive_http", "tls_inspection", "monitoring"]
        db.commit()
        return d

    shop = get_or_make("shop.synthetic.test")
    secure = get_or_make("secure.synthetic.test")
    synthetic.RECORDER.requests.clear()
    a = create_assessment(db, [shop, secure], ["passive_http", "tls_inspection"])
    db.commit()
    a = run_assessment(db, a.id)
    yield {"db": db, "assessment": a, "org": org, "shop": shop, "secure": secure, "requests": list(synthetic.RECORDER.requests)}
    db.close()


def test_assessment_completed(scanned):
    a = scanned["assessment"]
    assert a.status.value == "completed", a.error
    assert a.summary["requests"] > 5


def test_scanner_only_contacted_authorized_hosts_with_get_head(scanned):
    reqs = scanned["requests"]
    assert reqs, "no requests recorded"
    assert {r["host"] for r in reqs} <= {"shop.synthetic.test", "secure.synthetic.test"}
    assert {r["method"] for r in reqs} <= {"GET", "HEAD"}
    assert not any("169.254" in r["path"] or "evil.example" in r["host"] for r in reqs)


def test_scanner_never_sends_discovered_credentials(scanned):
    for r in scanned["requests"]:
        blob = json.dumps(r)
        assert "authorization" not in r["headers"] and "cookie" not in r["headers"]
        for raw in synthetic.SECRETS.values():
            assert raw not in blob, "a discovered value was sent in a request"


def test_expected_findings(scanned):
    db = scanned["db"]
    shop_ids = {f.check_id for f in db.scalars(select(SecurityFinding).where(SecurityFinding.domain_id == scanned["shop"].id))}
    for cid in ("missing-csp", "missing-hsts", "insecure-cookie", "no-https-redirect", "directory-listing", "public-source-map",
                "public-api-docs", "missing-security-txt", "tls-cert-invalid", "version-disclosure", "secret-aws-access-key-id",
                "secret-github-token", "nonprod-host-reference", "internal-host-reference"):
        assert cid in shop_ids, cid
    secure_ids = {f.check_id for f in db.scalars(select(SecurityFinding).where(SecurityFinding.domain_id == scanned["secure"].id))}
    assert "missing-csp" not in secure_ids and "missing-hsts" not in secure_ids and "security-txt" in secure_ids
    assert not any(f.severity.value == "critical" for f in db.scalars(select(SecurityFinding).where(SecurityFinding.category == "api")))


def test_no_plaintext_secret_anywhere_in_database(scanned):
    db = scanned["db"]
    tables = ["potential_secrets", "security_findings", "api_endpoints", "discovered_assets", "audit_logs", "assessments",
              "authorized_domains", "company_profiles", "notifications"]
    for t in tables:
        dump = " ".join(str(r) for r in db.execute(text(f"SELECT * FROM {t}")).all())
        for raw in synthetic.SECRETS.values():
            assert raw not in dump, f"raw synthetic secret found in {t}"
    # Metadata is encrypted at rest: raw DB column is ciphertext, ORM value is plaintext.
    raw_meta = db.execute(text("SELECT redacted_evidence, encrypted_metadata FROM potential_secrets LIMIT 1")).one()
    assert raw_meta[0].startswith("gAAAA") and "context" not in raw_meta[1]
    ps = db.scalars(select(PotentialSecret)).first()
    assert "*" in ps.redacted_evidence and "context" in ps.encrypted_metadata


def test_secrets_deduplicated(scanned):
    db = scanned["db"]
    rows = db.scalars(select(PotentialSecret).where(PotentialSecret.domain_id == scanned["shop"].id)).all()
    keys = [(r.rule_id, r.fingerprint) for r in rows]
    assert len(keys) == len(set(keys))


def test_company_profile_excludes_personal_email(scanned):
    db = scanned["db"]
    cp = db.scalar(select(CompanyProfile).where(CompanyProfile.domain_id == scanned["shop"].id))
    assert cp.company_name == "Synthetic Shop GmbH" and cp.country == "DE"
    assert cp.business_email == "info@shop.synthetic.test"
    assert "jane.doe@gmail.com" not in json.dumps(scanned["shop"].profile)
    assert cp.field_confidence["company_name"] >= 0.9


def test_rescan_uses_etag_and_keeps_findings(scanned):
    db = scanned["db"]
    before = {f.check_id for f in db.scalars(select(SecurityFinding).where(SecurityFinding.domain_id == scanned["shop"].id))}
    synthetic.RECORDER.requests.clear()
    a = create_assessment(db, [scanned["shop"]], ["passive_http"])
    db.commit()
    a = run_assessment(db, a.id)
    js = [r for r in synthetic.RECORDER.requests if r["path"] == "/assets/config.js"]
    assert js and js[-1]["headers"].get("if-none-match") == '"cfg-v1"'
    after = {f.check_id for f in db.scalars(select(SecurityFinding).where(SecurityFinding.domain_id == scanned["shop"].id))}
    assert before <= after
    assert not [c for c in a.summary["changes"] if "new API reference" in c or "script(s) changed" in c]


def test_tls_inspection_expired_and_self_signed():
    info = inspect_tls("expired.synthetic.test")
    assert info["certificate"]["expired"] is True
    ids = {f.check_id for f in tls_findings(info)}
    assert "tls-cert-expired" in ids
    info = inspect_tls("shop.synthetic.test")
    assert "self-signed" in (info["verify_error"] or "") and info["protocol"] in ("TLSv1.2", "TLSv1.3")
    assert info["legacy_protocols"]["TLSv1"] in ("rejected", "untestable")


# ------------------------------------------------------------------ reports
def test_reports_all_formats(client, scanned, db):
    make_user(db, "reporter@test.example", Role.analyst)
    login(client, "reporter@test.example")
    r = client.post("/api/reports", json={"organization_id": str(scanned["org"].id), "assessment_id": str(scanned["assessment"].id),
                                          "title": "Test report", "researcher_name": "Tester"})
    assert r.status_code == 201, r.text
    rep = r.json()
    assert set(rep["formats"]) == {"pdf", "html", "json", "csv"} and rep["finding_count"] > 5
    pdf = client.get(f"/api/reports/{rep['id']}/download/pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    html = client.get(f"/api/reports/{rep['id']}/download/html").text
    assert "require human verification" in html and "Authorized assessment scope" in html and "TEST-REF" in html
    js = client.get(f"/api/reports/{rep['id']}/download/json").json()
    assert js["findings"] and js["report"]["disclaimer"]
    csv_text = client.get(f"/api/reports/{rep['id']}/download/csv").text
    for blob in (pdf.content.decode("latin-1"), html, json.dumps(js), csv_text):
        for raw in synthetic.SECRETS.values():
            assert raw not in blob
    assert client.get(f"/api/reports/{rep['id']}/download/exe").status_code == 404


def test_csv_formula_injection_neutralized():
    from app.reports.generator import render_csv

    class F:  # minimal stand-in
        id = "1"; domain_id = 1; title = "=HYPERLINK(\"x\")"; category = "c"; confidence = 0.9; description = ""; evidence = "@x"
        affected_url = ""; business_impact = ""; remediation = ""; references = []
        from datetime import datetime as _d
        first_seen_at = last_seen_at = _d(2026, 1, 1)
        class _E:
            def __init__(self, v): self.value = v
        severity = _E("low"); classification = _E("informational"); status = _E("open")

    out = render_csv({"findings": [F()], "domains": {1: "x"}})
    assert "'=HYPERLINK" in out and "'@x" in out


# ------------------------------------------------------------------ CRM and outreach
def test_crm_and_outreach_require_human_steps(client, scanned, db):
    make_user(db, "crm@test.example", Role.analyst)
    login(client, "crm@test.example")
    p = db.scalar(select(Prospect).where(Prospect.organization_id == scanned["org"].id))
    assert p.stage in (PipelineStage.findings_identified, PipelineStage.report_prepared)
    pid = str(p.id)
    # cannot skip to "disclosure sent" without an approved, sent message
    assert client.patch(f"/api/prospects/{pid}", json={"stage": "disclosure_sent"}).status_code == 422
    # paid proposals blocked before the organization responds
    r = client.post("/api/outreach/drafts", json={"prospect_id": pid, "template_type": "assessment_proposal", "sender_name": "T"})
    assert r.status_code == 422
    r = client.post("/api/outreach/drafts", json={"prospect_id": pid, "template_type": "initial_disclosure", "sender_name": "Tess Tester",
                                                  "recipient": "security@shop-synthetic.example.com"})
    assert r.status_code == 201, r.text
    o = r.json()
    body = o["body"]
    assert "did not log in" in body and "redacted" in body.lower()
    for raw in synthetic.SECRETS.values():
        assert raw not in body
    assert not o["violations"]
    # cannot send a draft
    assert client.post(f"/api/outreach/{o['id']}/send", json={"via": "manual"}).status_code == 409
    # add coercive wording -> approval blocked
    client.patch(f"/api/outreach/{o['id']}", json={"body": body + "\nPay the fee unless you want this published."})
    client.post(f"/api/outreach/{o['id']}/submit")
    r = client.post(f"/api/outreach/{o['id']}/decision", json={"approve": True, "confirm_reviewed": True})
    assert r.status_code == 422 and "coercive" in r.json()["detail"]
    client.post(f"/api/outreach/{o['id']}/decision", json={"approve": False, "reason": "wording"})
    client.patch(f"/api/outreach/{o['id']}", json={"body": body})
    client.post(f"/api/outreach/{o['id']}/submit")
    assert client.post(f"/api/outreach/{o['id']}/decision", json={"approve": True}).status_code == 422  # must confirm review
    assert client.post(f"/api/outreach/{o['id']}/decision", json={"approve": True, "confirm_reviewed": True}).status_code == 200
    # SMTP is not configured: sending via SMTP refuses, manual works
    assert client.post(f"/api/outreach/{o['id']}/send", json={"via": "smtp"}).status_code == 422
    r = client.post(f"/api/outreach/{o['id']}/send", json={"via": "manual"})
    assert r.status_code == 200 and r.json()["status"] == "sent"
    db.expire_all()
    assert db.get(Prospect, p.id).stage == PipelineStage.disclosure_sent


def test_manual_review_gate(client, scanned, db):
    make_user(db, "crm2@test.example", Role.analyst)
    login(client, "crm2@test.example")
    from app.models import Organization

    org = Organization(name="Gate Org")
    db.add(org)
    db.flush()
    d = make_domain(db, "gate.example", org=org)
    db.add(SecurityFinding(domain_id=d.id, category="headers", check_id="missing-csp", title="t", description="d", severity="medium",
                           confidence=0.9, classification="confirmed_misconfiguration", fingerprint="f" * 64))
    p = Prospect(organization_id=org.id, stage=PipelineStage.findings_identified)
    db.add(p)
    db.commit()
    assert client.patch(f"/api/prospects/{p.id}", json={"stage": "report_prepared"}).status_code == 422
    f = db.scalar(select(SecurityFinding).where(SecurityFinding.domain_id == d.id))
    client.patch(f"/api/findings/{f.id}", json={"status": "confirmed"})
    assert client.patch(f"/api/prospects/{p.id}", json={"stage": "report_prepared"}).status_code == 200


# ------------------------------------------------------------------ monitoring
def test_monitoring_skips_expired_scope_and_detects_changes(scanned):
    from datetime import date, timedelta

    db = scanned["db"]
    d = scanned["secure"]
    job = MonitoringJob(domain_id=d.id, frequency="daily", next_run_at=monitoring.next_run("daily"))
    db.add(job)
    db.commit()
    # change a security header on the synthetic site, then run the monitoring job
    old = dict(synthetic.ROUTES["secure.synthetic.test"]["/"][1])
    synthetic.ROUTES["secure.synthetic.test"]["/"][1].pop("content-security-policy")
    try:
        a = monitoring.start_job(db, job)
        db.commit()
        a = run_assessment(db, a.id)
        assert any("content-security-policy changed" in c for c in a.summary["changes"])
        assert db.scalar(select(Notification).where(Notification.kind == "new_exposure"))
    finally:
        synthetic.ROUTES["secure.synthetic.test"]["/"][1].clear()
        synthetic.ROUTES["secure.synthetic.test"]["/"][1].update(old)
    d.expiration_date = date.today() - timedelta(days=1)
    db.commit()
    assert monitoring.start_job(db, job) is None and job.last_status == "skipped_scope"
    assert monitoring.expire_authorizations(db) >= 1
    db.commit()


# ------------------------------------------------------------------ rate limiting
def test_rate_limit_helpers():
    import time

    from app.core import ratelimit

    assert all(ratelimit.hit("t:key", 3) for _ in range(3)) and not ratelimit.hit("t:key", 3)
    t = time.monotonic()
    for _ in range(3):
        ratelimit.wait_for_slot("t:pace", per_minute=600)  # 0.1 s spacing
    assert time.monotonic() - t >= 0.18


def test_api_rate_limit(client, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr("app.main.settings", get_settings().model_copy(update={"api_rate_limit_per_minute": 5}))
    codes = [client.get("/api/auth/me").status_code for _ in range(8)]
    assert 429 in codes


def test_secure_delete(client, scanned, db):
    make_user(db, "purger@test.example", Role.admin)
    login(client, "purger@test.example")
    ps = db.scalars(select(PotentialSecret)).first()
    sid = ps.id
    assert client.delete(f"/api/secrets/{sid}").status_code == 204
    db.expire_all()
    assert db.get(PotentialSecret, sid) is None
    assert db.scalar(select(SecurityFinding).where(SecurityFinding.related_secret_id == sid)) is None
