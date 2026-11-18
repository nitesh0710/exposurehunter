"""Runs an assessment end to end and persists results. Called by the Celery worker."""
from __future__ import annotations

import logging
import uuid
from datetime import date, datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import sha256_hex
from app.intelligence.company import build_profile
from app.models import (
    APIEndpoint, Assessment, AssessmentScope, AssessmentStatus, AuthorizedDomain, CompanyProfile, DiscoveredAsset,
    FindingStatus, Method, Notification, PipelineStage, PIPELINE_ORDER, PotentialSecret, Prospect, SecretRule,
    SecretStatus, SecurityContact, SecurityFinding,
)
from app.scanners.api_discovery.extract import extract_endpoints
from app.scanners.headers import checks
from app.scanners.headers.checks import FindingDraft
from app.scanners.passive import discovery as disc
from app.scanners.passive import dns_records
from app.scanners.safe_http import SafeFetcher
from app.scanners.scope import ScopeGuard, scope_problems
from app.scanners.secrets.detector import compile_rules, scan_text
from app.scanners.tls.inspect import inspect_tls, tls_findings
from app.services.audit import audit
from app.services.findings import normalize

log = logging.getLogger(__name__)


class ScopeViolation(Exception):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- creation
def create_assessment(db: Session, domains: list[AuthorizedDomain], methods: list[str], user=None, name: str | None = None,
                      trigger: str = "manual") -> Assessment:
    """Validate scope for every domain and method before queueing. Raises ScopeViolation."""
    if not domains:
        raise ScopeViolation("No domains selected")
    orgs = {d.organization_id for d in domains}
    if len(orgs) != 1:
        raise ScopeViolation("An assessment covers domains of one organization")
    methods = sorted(set(methods) | {Method.passive_http.value})
    problems = {}
    for d in domains:
        p = scope_problems(d, Method.passive_http.value)
        for m in methods:
            if m != Method.passive_http.value:
                p += [x for x in scope_problems(d, m) if x not in p]
        if p:
            problems[d.domain] = p
    if problems:
        raise ScopeViolation("; ".join(f"{k}: {', '.join(v)}" for k, v in problems.items()))
    a = Assessment(organization_id=orgs.pop(), name=name or f"Assessment {date.today().isoformat()}",
                   status=AssessmentStatus.queued, trigger=trigger, requested_methods=methods,
                   created_by_id=user.id if user else None)
    db.add(a)
    db.flush()
    for d in domains:
        db.add(AssessmentScope(assessment_id=a.id, authorized_domain_id=d.id, domain=d.domain,
                               methods=[m for m in methods if m in d.permitted_methods],
                               authorization_basis=d.authorization_basis.value,
                               authorization_reference=d.authorization_reference, expiration_date=d.expiration_date))
    audit(db, "assessment.created", user, "assessment", a.id, {"domains": [d.domain for d in domains], "methods": methods, "trigger": trigger})
    return a


# --------------------------------------------------------------------------- persistence helpers
def _upsert_finding(db: Session, domain: AuthorizedDomain, assessment: Assessment, d: FindingDraft, now: datetime,
                    new_items: list[str], related_secret_id=None, related_endpoint_id=None) -> SecurityFinding:
    sev, cls = normalize(d.category, d.severity, d.confidence, d.classification)
    f = db.scalar(select(SecurityFinding).where(SecurityFinding.domain_id == domain.id, SecurityFinding.fingerprint == d.fingerprint))
    if f is None:
        f = SecurityFinding(domain_id=domain.id, fingerprint=d.fingerprint, first_seen_at=now, check_id=d.check_id)
        db.add(f)
        if sev not in ("informational",):
            new_items.append(f"{sev.upper()}: {d.title}")
    elif f.status == FindingStatus.remediated:
        f.status = FindingStatus.open
        f.resolved_at = None
        new_items.append(f"REGRESSION: {d.title}")
    f.assessment_id = assessment.id
    f.category, f.title, f.description = d.category, d.title[:300], d.description
    f.evidence, f.affected_url = d.evidence[:4000], (d.affected_url or "")[:2048] or None
    f.severity, f.classification, f.confidence = sev, cls, d.confidence
    f.business_impact, f.remediation, f.references = d.business_impact, d.remediation, d.references
    f.related_secret_id = related_secret_id or f.related_secret_id
    f.related_endpoint_id = related_endpoint_id or f.related_endpoint_id
    f.last_seen_at = now
    f.last_scanned_at = now
    return f


def _upsert_asset(db: Session, domain: AuthorizedDomain, assessment: Assessment, ff: disc.FetchedFile, now: datetime, techs=None):
    url = ff.url[:2048]
    a = db.scalar(select(DiscoveredAsset).where(DiscoveredAsset.domain_id == domain.id, DiscoveredAsset.url == url))
    if a is None:
        a = DiscoveredAsset(domain_id=domain.id, url=url, asset_type=ff.kind)
        db.add(a)
    a.assessment_id = assessment.id
    a.asset_type = ff.kind
    if ff.status != 304:
        a.status_code, a.content_type = ff.status, (ff.content_type or "")[:200]
        a.content_length, a.content_hash = ff.size, ff.content_hash
        a.etag, a.last_modified = ff.etag, ff.last_modified
    a.title = ff.title
    if techs is not None:
        a.technologies = techs
    a.meta = {"truncated": ff.truncated, "server": ff.headers.get("server"), "source_map": ff.source_map}
    a.last_scanned_at = now
    return a


def _advance_prospect(db: Session, org_id, has_findings: bool, contact_email: str | None, security_contact: str | None):
    p = db.scalar(select(Prospect).where(Prospect.organization_id == org_id))
    if p is None:
        p = Prospect(organization_id=org_id, stage=PipelineStage.newly_discovered)
        db.add(p)
    if has_findings and PIPELINE_ORDER.index(p.stage) < PIPELINE_ORDER.index(PipelineStage.findings_identified):
        p.stage = PipelineStage.findings_identified
    p.contact_email = p.contact_email or contact_email
    p.security_contact = p.security_contact or security_contact


# --------------------------------------------------------------------------- main
def run_assessment(db: Session, assessment_id: uuid.UUID) -> Assessment:
    a = db.get(Assessment, assessment_id)
    if a is None:
        raise ValueError("assessment not found")
    a.status, a.started_at, a.error = AssessmentStatus.running, utcnow(), None
    a.log = []
    db.commit()

    def note(msg: str):
        a.log = [*a.log, {"t": utcnow().isoformat(), "msg": msg[:500]}]

    try:
        scopes = list(a.scopes)
        valid: list[tuple[AssessmentScope, AuthorizedDomain]] = []
        for sc in scopes:
            d = sc.authorized_domain
            # Re-check at run time: authorization may have been revoked or expired since queueing.
            problems = scope_problems(d, Method.passive_http.value)
            if problems:
                sc.result = {"blocked": True, "problems": problems}
                note(f"{d.domain}: blocked by scope check ({'; '.join(problems)})")
                continue
            valid.append((sc, d))
        if not valid:
            a.status, a.completed_at = AssessmentStatus.blocked, utcnow()
            a.error = "No domain passed the scope check at run time"
            audit(db, "assessment.blocked", None, "assessment", a.id, {"reason": a.error})
            db.commit()
            return a

        guard = ScopeGuard.for_domains([d for _, d in valid])
        rate = {d.domain: d.max_requests_per_minute for _, d in valid}
        rules = compile_rules([
            dict(rule_id=r.rule_id, name=r.name, category=r.category, pattern=r.pattern, secret_group=r.secret_group,
                 min_entropy=r.min_entropy, base_confidence=r.base_confidence, severity=r.severity.value,
                 publishable=r.publishable, remediation=r.remediation)
            for r in db.scalars(select(SecretRule).where(SecretRule.enabled)).all()
        ])
        totals = {"findings": 0, "new": 0, "secrets": 0, "endpoints": 0, "assets": 0, "requests": 0}
        all_changes: list[str] = []
        with SafeFetcher(guard, rate) as fetcher:
            for sc, d in valid:
                changes = _scan_domain(db, a, sc, d, fetcher, guard, rules, totals, note)
                all_changes += [f"{d.domain}: {c}" for c in changes]
                db.commit()
            totals["requests"] = fetcher.request_count
        a.summary = {**totals, "changes": all_changes[:100]}
        a.status, a.completed_at = AssessmentStatus.completed, utcnow()
        if all_changes:
            db.add(Notification(kind="new_exposure" if a.trigger == "monitoring" else "scan_completed",
                                title=f"{a.organization.name}: {len(all_changes)} new or changed item(s)",
                                message="\n".join(all_changes[:20]), link=f"/assessments/{a.id}"))
        audit(db, "assessment.completed", None, "assessment", a.id, {k: v for k, v in totals.items()})
        db.commit()
    except Exception as e:  # noqa: BLE001
        log.exception("assessment failed")
        db.rollback()
        a = db.get(Assessment, assessment_id)
        a.status, a.completed_at, a.error = AssessmentStatus.failed, utcnow(), f"{type(e).__name__}: {str(e)[:1000]}"
        db.add(Notification(kind="scan_failed", title=f"Assessment failed: {a.name}", message=a.error, link=f"/assessments/{a.id}"))
        db.commit()
    return a


def _scan_domain(db: Session, a: Assessment, sc: AssessmentScope, d: AuthorizedDomain, fetcher: SafeFetcher,
                 guard: ScopeGuard, rules, totals: dict, note) -> list[str]:
    now = utcnow()
    methods = set(sc.methods)
    new_items: list[str] = []
    prev_assets = {x.url: {"etag": x.etag, "last_modified": x.last_modified, "content_hash": x.content_hash,
                           "source_map": (x.meta or {}).get("source_map")}
                   for x in db.scalars(select(DiscoveredAsset).where(DiscoveredAsset.domain_id == d.id)).all()}
    prev_snapshot = (d.profile or {}).get("snapshot", {})
    note(f"{d.domain}: discovery started")
    res = disc.discover(fetcher, d.domain, prev_assets)
    if res.base_url is None:
        sc.result = {"error": "; ".join(res.errors)[:1000]}
        note(f"{d.domain}: unreachable")
        d.last_scanned_at = now
        return []

    drafts: list[FindingDraft] = []
    home = res.home if res.https_ok else res.http_home
    is_https = res.base_url.startswith("https://")
    drafts += checks.check_security_headers(home.final_url, home.headers, "html" in disc._ctype(home), is_https)
    drafts += checks.check_disclosure_headers(home.final_url, home.headers)
    drafts += checks.check_cookies(home.final_url, home.header_list, is_https)
    hh = res.http_home
    drafts += checks.check_https_redirect(f"http://{d.domain}/", hh.status if hh else None, hh.redirects if hh else [],
                                          res.https_ok, hh.error if hh else None)
    for ff in res.files:
        if ff.kind == "page":
            drafts += checks.check_body_indicators(ff.url, ff.text, ff.content_type)
    drafts += [checks.source_map_finding(m["js_url"], m["map_url"], m["status"], m.get("size")) for m in res.source_maps]
    for doc in res.api_docs:
        drafts.append(FindingDraft(
            "public-api-docs", "api", "API documentation publicly accessible",
            "An OpenAPI/Swagger document or UI is reachable without authentication.", "low", 0.85, "potential_exposure",
            "Public API documentation maps every endpoint and parameter; this is fine for public APIs but not for internal ones.",
            "If the API is not meant to be public, restrict the documentation behind authentication or remove it from production.",
            evidence=f"GET {doc['url']} -> 200 ({doc['content_type']})", affected_url=doc["url"], key=doc["url"],
            references=["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"]))
    drafts += checks.informational_file_findings(res.robots, res.sitemap, res.security_txt, res.base_url)

    # ---- assets ----
    home_ff = next((f for f in res.files if f.kind == "page"), None)
    for ff in res.files:
        if ff.kind == "inline_script":
            continue
        _upsert_asset(db, d, a, ff, now, techs=res.profile.get("technologies") if ff is home_ff else None)
        totals["assets"] += 1
    for sub in res.subdomain_refs:
        _upsert_asset(db, d, a, disc.FetchedFile(url=f"https://{sub}/", kind="subdomain_ref", status=None, content_type="",
                                                 text="", headers={}), now)

    # ---- TLS ----
    tls_info = None
    if Method.tls_inspection.value in methods and not scope_problems(d, Method.tls_inspection.value):
        host = urlsplit(res.base_url).hostname
        tls_info = inspect_tls(host)
        drafts += tls_findings(tls_info)
        note(f"{d.domain}: TLS inspected ({tls_info.get('protocol') or tls_info.get('error')})")

    if res.tls_verify_failed and not any(dr.check_id == "tls-cert-invalid" for dr in drafts):
        drafts.append(FindingDraft(
            "tls-cert-invalid", "tls", "TLS certificate does not validate",
            f"Certificate validation failed while retrieving the site: {res.tls_verify_failed}.", "high", 0.85,
            "confirmed_misconfiguration",
            "Browsers warn users or refuse to connect; connections are open to interception.",
            "Install a certificate from a trusted CA that covers this hostname and serve the full chain.",
            evidence=f"GET {res.base_url}/ -> certificate verify failed: {res.tls_verify_failed}", affected_url=res.base_url,
            references=["https://ssl-config.mozilla.org/"]))

    # ---- DNS ----
    dns_info = None
    if Method.dns_lookup.value in methods and not scope_problems(d, Method.dns_lookup.value):
        dns_info = dns_records.lookup(d.domain)
        if dns_info["records"].get("MX") and not dns_info.get("has_dmarc"):
            drafts.append(FindingDraft(
                "no-dmarc", "information", "No DMARC record for a domain that receives email",
                "The domain has MX records but no _dmarc TXT record.", "low", 0.9, "confirmed_misconfiguration",
                "Without DMARC, attackers can more easily send email that appears to come from this domain (phishing).",
                "Publish a DMARC record, starting with p=none and reporting, then move to quarantine/reject.",
                evidence=f"MX={', '.join(dns_info['records']['MX'][:3])}; _dmarc.{d.domain} TXT: none",
                affected_url=f"dns:{d.domain}", references=["https://dmarc.org/overview/"]))
        if dns_info["records"].get("MX") and not dns_info.get("spf"):
            drafts.append(FindingDraft(
                "no-spf", "information", "No SPF record for a domain that receives email", "No v=spf1 TXT record was found.",
                "low", 0.85, "confirmed_misconfiguration", "Spoofed email from this domain is harder for receivers to reject.",
                "Publish an SPF record listing your legitimate mail senders.", evidence=f"TXT records: {len(dns_info['records'].get('TXT', []))}, none with v=spf1",
                affected_url=f"dns:{d.domain}", references=["https://www.rfc-editor.org/rfc/rfc7208"]))

    # ---- browser inspection (optional) ----
    browser_note = None
    extra_scripts: list[tuple[str, str]] = []
    if Method.browser_inspection.value in methods and not scope_problems(d, Method.browser_inspection.value):
        from app.scanners.javascript import browser

        br = browser.inspect(res.base_url + "/", guard, f"{a.id}-{d.domain}.png")
        browser_note = {"available": br.available, "error": br.error, "scripts": len(br.scripts),
                        "blocked_requests": len(br.blocked_requests), "screenshot": br.screenshot_path}
        known = {f.url for f in res.files}
        extra_scripts = [(u, t) for u, t in br.scripts if u not in known]
        note(f"{d.domain}: browser inspection {'ok' if not br.error else br.error}")

    # ---- API endpoints ----
    analysed = [(f.url, f.text, f.kind) for f in res.files if f.text and f.kind in ("page", "script", "inline_script")]
    analysed += [(u, t, "script") for u, t in extra_scripts]
    seen_endpoints: set[str] = set()
    hosts_flagged: dict[str, list] = {}
    for url, text, kind in analysed:
        for ref in extract_endpoints(text, url, guard.host_in_scope):
            if ref.fingerprint in seen_endpoints:
                continue
            seen_endpoints.add(ref.fingerprint)
            e = db.scalar(select(APIEndpoint).where(APIEndpoint.domain_id == d.id, APIEndpoint.fingerprint == ref.fingerprint))
            if e is None:
                e = APIEndpoint(domain_id=d.id, fingerprint=ref.fingerprint, first_seen_at=now, value=ref.value,
                                endpoint_type=ref.endpoint_type, source_url=url[:2048])
                db.add(e)
            e.assessment_id = a.id
            e.host, e.in_scope_host = ref.host, ref.in_scope_host
            e.source_url, e.line_number, e.context = url[:2048], ref.line_number, ref.context
            e.classification, e.confidence = ref.classification, ref.confidence
            e.last_seen_at = e.last_scanned_at = now
            totals["endpoints"] += 1
            if ref.endpoint_type in ("internal_host", "dev_or_staging") and ref.host:
                hosts_flagged.setdefault(ref.host, []).append((ref, url, e))
    # Unchanged (304) scripts: carry their earlier observations forward instead of letting them go stale.
    unchanged = [f.url[:2048] for f in res.files if f.kind == "script" and f.status == 304]
    if unchanged:
        for e in db.scalars(select(APIEndpoint).where(APIEndpoint.domain_id == d.id, APIEndpoint.source_url.in_(unchanged))).all():
            e.last_seen_at = e.last_scanned_at = now
            seen_endpoints.add(e.fingerprint)
            if e.endpoint_type in ("internal_host", "dev_or_staging") and e.host and e.host not in hosts_flagged:
                from app.scanners.api_discovery.extract import EndpointRef
                hosts_flagged[e.host] = [(EndpointRef(e.value, e.endpoint_type, e.host, e.in_scope_host, e.line_number, e.context or "",
                                                      e.classification.value, e.confidence, e.fingerprint), e.source_url, e)]
        carried = db.scalars(select(PotentialSecret).where(PotentialSecret.domain_id == d.id, PotentialSecret.source_url.in_(unchanged))).all()
        for ps in carried:
            ps.last_seen_at = ps.last_scanned_at = now
        if carried:
            for f in db.scalars(select(SecurityFinding).where(SecurityFinding.related_secret_id.in_([p.id for p in carried]))).all():
                f.last_seen_at = f.last_scanned_at = now
        note(f"{d.domain}: {len(unchanged)} unchanged script(s) skipped via ETag/Last-Modified")
    db.flush()
    for host, refs in hosts_flagged.items():
        ref, url, e = refs[0]
        internal = ref.endpoint_type == "internal_host"
        drafts.append(FindingDraft(
            "internal-host-reference" if internal else "nonprod-host-reference", "api",
            ("Internal-looking hostname referenced in public code" if internal else "Development/staging environment referenced in public code") + f": {host}",
            f"Public code references {host} ({len(refs)} reference(s)). This is an indicator only; the host was not contacted.",
            "low", ref.confidence, "unverified_indicator",
            "Non-production or internal hosts are often less protected; their names help attackers map infrastructure.",
            "Remove references to internal or non-production hosts from production builds (check build-time environment variables).",
            evidence=f"{url} line {ref.line_number}: {ref.context[:200]}", affected_url=url, key=host,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"]))

    # ---- secrets ----
    for url, text, kind in analysed + [(f.url, f.text, f.kind) for f in res.files if f.kind in ("api_doc",) and f.text]:
        for m in scan_text(text, url, rules):
            fname = urlsplit(url).path.rsplit("/", 1)[-1][:300] or "/"
            ps = db.scalar(select(PotentialSecret).where(PotentialSecret.domain_id == d.id,
                                                         PotentialSecret.rule_id == m.rule_id,
                                                         PotentialSecret.fingerprint == m.fingerprint))
            is_new = ps is None
            if ps is not None and ps.source_url != url[:2048]:
                if ps.last_scanned_at == now:  # already recorded in this run from another URL
                    if url[:2048] not in (ps.locations or []):
                        ps.locations = [*(ps.locations or []), url[:2048]][:50]
                    continue
            if ps is None:
                ps = PotentialSecret(domain_id=d.id, fingerprint=m.fingerprint, source_url=url[:2048], detected_at=now,
                                     category=m.category, rule_id=m.rule_id, confidence=m.confidence, severity=m.severity,
                                     redacted_evidence=m.redacted)
                db.add(ps)
            ps.assessment_id = a.id
            ps.category, ps.rule_id, ps.file_name, ps.line_number = m.category, m.rule_id, fname, m.line_number
            ps.confidence = m.confidence
            sev, _ = normalize("secret", "informational" if m.publishable else m.severity, m.confidence, "potential_exposure")
            ps.severity = sev
            ps.redacted_evidence = m.redacted
            ps.encrypted_metadata = {"context": m.redacted_context, "entropy": m.entropy, "length": m.length,
                                     "rule_name": m.name, "reasons": m.reasons, "confidence_label": m.confidence_label}
            ps.remediation = m.remediation
            ps.last_seen_at = ps.last_scanned_at = now
            if ps.status == SecretStatus.remediated:
                ps.status = SecretStatus.requires_manual_verification
            db.flush()
            totals["secrets"] += 1 if is_new else 0
            drafts_secret = FindingDraft(
                f"secret-{m.rule_id}", "secret", f"Possible {m.name} in public file",
                f"A string matching the pattern for a {m.name} was found in {fname}. It has not been validated or used; "
                "manual verification is required.", "informational" if m.publishable else m.severity, m.confidence,
                "informational" if m.publishable else ("potential_exposure" if m.confidence >= 0.6 else "unverified_indicator"),
                "If this is a live credential, anyone can use it with the privileges it grants." if not m.publishable
                else "This key type is designed to be public; listed for completeness.",
                m.remediation, evidence=f"{url} line {m.line_number}: {m.redacted}", affected_url=url,
                key=f"{m.rule_id}|{m.fingerprint}", references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
                                                          "https://cwe.mitre.org/data/definitions/798.html"])
            _upsert_finding(db, d, a, drafts_secret, now, new_items, related_secret_id=ps.id)

    # ---- findings ----
    for dr in drafts:
        _upsert_finding(db, d, a, dr, now, new_items)
    totals["findings"] += len(drafts)
    totals["new"] += len(new_items)

    # ---- change detection for monitoring ----
    hdr_keys = ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy",
                "permissions-policy", "x-frame-options"]
    snapshot = {
        "headers": {k: home.headers.get(k) for k in hdr_keys},
        "cert_sha256": (tls_info or {}).get("certificate", {}).get("sha256") if tls_info else prev_snapshot.get("cert_sha256"),
        "cert_not_after": (tls_info or {}).get("certificate", {}).get("not_after") if tls_info else prev_snapshot.get("cert_not_after"),
        "endpoints": sorted(seen_endpoints)[:2000],
        "scripts": {f.url: f.content_hash for f in res.files if f.kind == "script"},
    }
    changes = list(new_items)
    if prev_snapshot:
        for k in hdr_keys:
            if prev_snapshot.get("headers", {}).get(k) != snapshot["headers"][k]:
                changes.append(f"header {k} changed")
        if tls_info and prev_snapshot.get("cert_sha256") and prev_snapshot["cert_sha256"] != snapshot["cert_sha256"]:
            changes.append("TLS certificate changed")
        added = set(snapshot["endpoints"]) - set(prev_snapshot.get("endpoints", []))
        if added:
            changes.append(f"{len(added)} new API reference(s) in public code")
        changed_js = [u for u, h in snapshot["scripts"].items() if prev_snapshot.get("scripts", {}).get(u) not in (None, h)]
        if changed_js:
            changes.append(f"{len(changed_js)} public script(s) changed")

    # ---- profile & company intelligence ----
    d.profile = {**res.profile, "tls": tls_info, "dns": dns_info, "browser": browser_note, "snapshot": snapshot,
                 "errors": res.errors[:20], "last_assessment_id": str(a.id)}
    d.last_scanned_at = now
    sc.last_scanned_at = now
    sc.result = {"requests": res.request_count, "files": len(res.files), "findings": len(drafts), "new": len(new_items),
                 "browser": browser_note}
    cp_data = build_profile(res, d.domain)
    cp = db.scalar(select(CompanyProfile).where(CompanyProfile.domain_id == d.id))
    if cp is None:
        cp = CompanyProfile(organization_id=d.organization_id, domain_id=d.id)
        db.add(cp)
    for k in ("company_name", "website", "industry", "description", "business_email", "contact_page", "vdp_url",
              "linkedin_url", "country", "address"):
        setattr(cp, k, cp_data.get(k))
    cp.security_txt = cp_data.get("security_txt") or {}
    cp.field_confidence, cp.sources, cp.last_scanned_at = cp_data["field_confidence"], cp_data["sources"], now
    for old in db.scalars(select(SecurityContact).where(SecurityContact.organization_id == d.organization_id,
                                                        SecurityContact.source_url.like(f"%{d.domain}%"))).all():
        db.delete(old)
    for c in cp_data["contacts"]:
        db.add(SecurityContact(organization_id=d.organization_id, **c))
    org = d.organization
    org.industry = org.industry or cp.industry
    org.country = org.country or cp.country
    org.website = org.website or cp.website
    sec = next((c["value"] for c in cp_data["contacts"] if c.get("preferred")), None)
    has = db.query(SecurityFinding).filter(SecurityFinding.domain_id == d.id,
                                          SecurityFinding.severity != "informational").count() > 0
    _advance_prospect(db, d.organization_id, has, cp.business_email, sec)
    note(f"{d.domain}: done ({res.request_count} requests, {len(drafts)} checks reported, {len(new_items)} new)")
    return changes


def snapshot_hash(obj) -> str:
    return sha256_hex(repr(obj))
