import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.api.common import Pager, get_or_404
from app.core.db import get_db
from app.core.deps import client_ip, require_admin, require_analyst, require_viewer
from app.models import (
    APIEndpoint, AuthorizedDomain, Classification, CompanyProfile, DiscoveredAsset, FindingStatus, Organization,
    PotentialSecret, SecretStatus, SecurityContact, SecurityFinding, Severity, User,
)
from app.services.audit import audit
from app.services.findings import confidence_label

router = APIRouter(prefix="/api", tags=["data"])


def _domain_map(db: Session) -> dict:
    return {d.id: (d.domain, d.organization_id) for d in db.scalars(select(AuthorizedDomain)).all()}


def _date_filters(stmt, col, date_from: str | None, date_to: str | None):
    if date_from:
        stmt = stmt.where(col >= datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc))
    if date_to:
        stmt = stmt.where(col <= datetime.fromisoformat(date_to + "T23:59:59").replace(tzinfo=timezone.utc))
    return stmt


def _org_filters(stmt, domain_col, industry: str | None, country: str | None, organization_id: uuid.UUID | None):
    if industry or country or organization_id:
        sub = select(AuthorizedDomain.id).join(Organization)
        if industry:
            sub = sub.where(Organization.industry == industry)
        if country:
            sub = sub.where(Organization.country == country)
        if organization_id:
            sub = sub.where(Organization.id == organization_id)
        stmt = stmt.where(domain_col.in_(sub))
    return stmt


# ------------------------------------------------------------------ assets
@router.get("/assets")
def list_assets(domain_id: uuid.UUID | None = None, asset_type: str | None = None, q: str | None = None, pager: Pager = Depends(),
                db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(DiscoveredAsset).order_by(DiscoveredAsset.last_scanned_at.desc().nullslast(), DiscoveredAsset.url)
    if domain_id:
        stmt = stmt.where(DiscoveredAsset.domain_id == domain_id)
    if asset_type:
        stmt = stmt.where(DiscoveredAsset.asset_type == asset_type)
    if q:
        stmt = stmt.where(or_(DiscoveredAsset.url.ilike(f"%{q}%"), DiscoveredAsset.title.ilike(f"%{q}%")))
    dm = _domain_map(db)
    return pager.run(db, stmt, lambda a: {
        "id": a.id, "domain": dm.get(a.domain_id, ("?",))[0], "domain_id": a.domain_id, "url": a.url, "asset_type": a.asset_type,
        "status_code": a.status_code, "content_type": a.content_type, "content_length": a.content_length,
        "content_hash": a.content_hash, "etag": a.etag, "title": a.title, "technologies": a.technologies,
        "last_scanned_at": a.last_scanned_at})


# ------------------------------------------------------------------ API endpoints
@router.get("/endpoints")
def list_endpoints(domain_id: uuid.UUID | None = None, endpoint_type: str | None = None, classification: str | None = None,
                   q: str | None = None, min_confidence: float | None = None, pager: Pager = Depends(),
                   db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(APIEndpoint).order_by(APIEndpoint.last_seen_at.desc())
    if domain_id:
        stmt = stmt.where(APIEndpoint.domain_id == domain_id)
    if endpoint_type:
        stmt = stmt.where(APIEndpoint.endpoint_type == endpoint_type)
    if classification:
        stmt = stmt.where(APIEndpoint.classification == Classification(classification))
    if q:
        stmt = stmt.where(or_(APIEndpoint.value.ilike(f"%{q}%"), APIEndpoint.source_url.ilike(f"%{q}%")))
    if min_confidence is not None:
        stmt = stmt.where(APIEndpoint.confidence >= min_confidence)
    dm = _domain_map(db)
    return pager.run(db, stmt, lambda e: {
        "id": e.id, "domain": dm.get(e.domain_id, ("?",))[0], "value": e.value, "endpoint_type": e.endpoint_type, "host": e.host,
        "in_scope_host": e.in_scope_host, "source_url": e.source_url, "line_number": e.line_number, "context": e.context,
        "classification": e.classification.value, "confidence": e.confidence, "confidence_label": confidence_label(e.confidence),
        "first_seen_at": e.first_seen_at, "last_seen_at": e.last_seen_at})


# ------------------------------------------------------------------ potential secrets
def secret_out(s: PotentialSecret, dm: dict) -> dict:
    meta = s.encrypted_metadata or {}
    return {"id": s.id, "domain": dm.get(s.domain_id, ("?",))[0], "category": s.category, "rule_id": s.rule_id,
            "rule_name": meta.get("rule_name"), "source_url": s.source_url, "file_name": s.file_name, "line_number": s.line_number,
            "confidence": s.confidence, "confidence_label": confidence_label(s.confidence), "severity": s.severity.value,
            "fingerprint": s.fingerprint[:16], "redacted_evidence": s.redacted_evidence, "context": meta.get("context"),
            "entropy": meta.get("entropy"), "length": meta.get("length"), "reasons": meta.get("reasons", []),
            "status": s.status.value, "remediation": s.remediation, "detected_at": s.detected_at, "last_seen_at": s.last_seen_at}


@router.get("/secrets")
def list_secrets(domain_id: uuid.UUID | None = None, category: str | None = None, status: str | None = None,
                 severity: str | None = None, min_confidence: float | None = None, q: str | None = None,
                 pager: Pager = Depends(), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(PotentialSecret).order_by(PotentialSecret.detected_at.desc())
    if domain_id:
        stmt = stmt.where(PotentialSecret.domain_id == domain_id)
    if category:
        stmt = stmt.where(PotentialSecret.category == category)
    if status:
        stmt = stmt.where(PotentialSecret.status == SecretStatus(status))
    if severity:
        stmt = stmt.where(PotentialSecret.severity == Severity(severity))
    if min_confidence is not None:
        stmt = stmt.where(PotentialSecret.confidence >= min_confidence)
    if q:
        stmt = stmt.where(or_(PotentialSecret.source_url.ilike(f"%{q}%"), PotentialSecret.category.ilike(f"%{q}%")))
    dm = _domain_map(db)
    return pager.run(db, stmt, lambda s: secret_out(s, dm))


class SecretUpdate(BaseModel):
    status: str = Field(pattern="^(requires_manual_verification|confirmed_exposure|false_positive|remediated)$")


@router.patch("/secrets/{secret_id}")
def update_secret(secret_id: uuid.UUID, body: SecretUpdate, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_analyst)):
    s = get_or_404(db, PotentialSecret, secret_id)
    s.status = SecretStatus(body.status)
    linked = db.scalars(select(SecurityFinding).where(SecurityFinding.related_secret_id == s.id)).all()
    for f in linked:
        f.status = {"false_positive": FindingStatus.false_positive, "remediated": FindingStatus.remediated,
                    "confirmed_exposure": FindingStatus.confirmed}.get(body.status, FindingStatus.open)
        if body.status == "confirmed_exposure":
            f.classification = Classification.potential_exposure
    audit(db, "secret.status_changed", user, "potential_secret", s.id, {"status": body.status}, client_ip(request))
    db.commit()
    return secret_out(s, _domain_map(db))


@router.delete("/secrets/{secret_id}", status_code=204)
def purge_secret(secret_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    """Secure deletion: overwrite encrypted fields, then delete the row and its linked finding evidence."""
    s = get_or_404(db, PotentialSecret, secret_id)
    s.redacted_evidence = "purged"
    s.encrypted_metadata = {}
    s.fingerprint = "0" * 64
    db.flush()
    db.execute(update(SecurityFinding).where(SecurityFinding.related_secret_id == s.id)
               .values(evidence="[purged]", related_secret_id=None, status=FindingStatus.false_positive))
    audit(db, "secret.purged", user, "potential_secret", s.id, {"source_url": s.source_url}, client_ip(request))
    db.delete(s)
    db.commit()


# ------------------------------------------------------------------ findings
def finding_out(f: SecurityFinding, dm: dict) -> dict:
    dom = dm.get(f.domain_id, ("?", None))
    return {"id": f.id, "domain": dom[0], "domain_id": f.domain_id, "organization_id": dom[1], "category": f.category,
            "check_id": f.check_id, "title": f.title, "description": f.description, "evidence": f.evidence,
            "affected_url": f.affected_url, "severity": f.severity.value, "confidence": f.confidence,
            "confidence_label": confidence_label(f.confidence), "classification": f.classification.value,
            "business_impact": f.business_impact, "remediation": f.remediation, "references": f.references,
            "status": f.status.value, "reviewer_notes": f.reviewer_notes, "assigned_to_id": f.assigned_to_id,
            "related_secret_id": f.related_secret_id, "first_seen_at": f.first_seen_at, "last_seen_at": f.last_seen_at,
            "resolved_at": f.resolved_at}


@router.get("/findings")
def list_findings(domain_id: uuid.UUID | None = None, organization_id: uuid.UUID | None = None, severity: str | None = None,
                  category: str | None = None, classification: str | None = None, status: str | None = None,
                  min_confidence: float | None = None, industry: str | None = None, country: str | None = None,
                  date_from: str | None = None, date_to: str | None = None, q: str | None = None,
                  sort: str = "severity", pager: Pager = Depends(), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(SecurityFinding)
    if domain_id:
        stmt = stmt.where(SecurityFinding.domain_id == domain_id)
    stmt = _org_filters(stmt, SecurityFinding.domain_id, industry, country, organization_id)
    for col, val, enum in ((SecurityFinding.severity, severity, Severity), (SecurityFinding.classification, classification, Classification),
                           (SecurityFinding.status, status, FindingStatus)):
        if val:
            vals = [enum(v) for v in val.split(",")]
            stmt = stmt.where(col.in_(vals))
    if category:
        stmt = stmt.where(SecurityFinding.category.in_(category.split(",")))
    if min_confidence is not None:
        stmt = stmt.where(SecurityFinding.confidence >= min_confidence)
    stmt = _date_filters(stmt, SecurityFinding.last_seen_at, date_from, date_to)
    if q:
        stmt = stmt.where(or_(SecurityFinding.title.ilike(f"%{q}%"), SecurityFinding.affected_url.ilike(f"%{q}%"),
                              SecurityFinding.check_id.ilike(f"%{q}%")))
    from sqlalchemy import case

    sev_rank = case({Severity.critical: 0, Severity.high: 1, Severity.medium: 2, Severity.low: 3, Severity.informational: 4},
                    value=SecurityFinding.severity)
    order = {"severity": (sev_rank, SecurityFinding.confidence.desc()), "newest": (SecurityFinding.first_seen_at.desc(),),
             "confidence": (SecurityFinding.confidence.desc(),), "title": (SecurityFinding.title,)}.get(sort, (sev_rank,))
    stmt = stmt.order_by(*order, SecurityFinding.id)
    dm = _domain_map(db)
    return pager.run(db, stmt, lambda f: finding_out(f, dm))


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    return finding_out(get_or_404(db, SecurityFinding, finding_id), _domain_map(db))


class FindingUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_review|confirmed|false_positive|remediated|accepted_risk)$")
    reviewer_notes: str | None = Field(default=None, max_length=10000)
    assigned_to_id: uuid.UUID | None = None
    severity: str | None = Field(default=None, pattern="^(critical|high|medium|low|informational)$")


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: uuid.UUID, body: FindingUpdate, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_analyst)):
    f = get_or_404(db, SecurityFinding, finding_id)
    ch = body.model_dump(exclude_unset=True)
    if "status" in ch:
        f.status = FindingStatus(ch["status"])
        f.resolved_at = datetime.now(timezone.utc) if f.status in (FindingStatus.remediated, FindingStatus.false_positive) else None
    if "reviewer_notes" in ch:
        f.reviewer_notes = ch["reviewer_notes"]
    if "assigned_to_id" in ch:
        f.assigned_to_id = ch["assigned_to_id"]
    if "severity" in ch:
        # Manual override is recorded; API references still cannot be critical.
        if f.category == "api" and ch["severity"] == "critical":
            raise HTTPException(422, "API reference findings cannot be rated critical")
        f.severity = Severity(ch["severity"])
    audit(db, "finding.updated", user, "security_finding", f.id, {k: str(v) for k, v in ch.items() if k != "reviewer_notes"},
          client_ip(request))
    db.commit()
    return finding_out(f, _domain_map(db))


class BulkFindingUpdate(BaseModel):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    status: str = Field(pattern="^(open|in_review|confirmed|false_positive|remediated|accepted_risk)$")


@router.post("/findings/bulk-status")
def bulk_status(body: BulkFindingUpdate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    n = 0
    for f in db.scalars(select(SecurityFinding).where(SecurityFinding.id.in_(body.ids))).all():
        f.status = FindingStatus(body.status)
        n += 1
    audit(db, "finding.bulk_updated", user, None, None, {"count": n, "status": body.status}, client_ip(request))
    db.commit()
    return {"updated": n}


# ------------------------------------------------------------------ company intelligence
@router.get("/companies")
def list_companies(q: str | None = None, industry: str | None = None, country: str | None = None, pager: Pager = Depends(),
                   db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(CompanyProfile).order_by(CompanyProfile.company_name)
    if q:
        stmt = stmt.where(or_(CompanyProfile.company_name.ilike(f"%{q}%"), CompanyProfile.website.ilike(f"%{q}%"),
                              CompanyProfile.business_email.ilike(f"%{q}%")))
    if industry:
        stmt = stmt.where(CompanyProfile.industry == industry)
    if country:
        stmt = stmt.where(CompanyProfile.country == country)

    def out(c: CompanyProfile):
        contacts = db.scalars(select(SecurityContact).where(SecurityContact.organization_id == c.organization_id)).all()
        return {"id": c.id, "organization_id": c.organization_id, "company_name": c.company_name, "website": c.website,
                "industry": c.industry, "description": c.description, "business_email": c.business_email,
                "contact_page": c.contact_page, "vdp_url": c.vdp_url, "linkedin_url": c.linkedin_url, "country": c.country,
                "address": c.address, "security_txt": c.security_txt, "field_confidence": c.field_confidence, "sources": c.sources,
                "last_scanned_at": c.last_scanned_at,
                "security_contacts": [{"type": x.contact_type, "value": x.value, "confidence": x.confidence,
                                       "preferred": x.preferred, "source_url": x.source_url} for x in contacts]}
    return pager.run(db, stmt, out)


class CompanyEdit(BaseModel):
    company_name: str | None = Field(default=None, max_length=300)
    industry: str | None = Field(default=None, max_length=120)
    country: str | None = Field(default=None, max_length=80)
    business_email: str | None = Field(default=None, max_length=320)
    description: str | None = Field(default=None, max_length=5000)


@router.patch("/companies/{company_id}")
def edit_company(company_id: uuid.UUID, body: CompanyEdit, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_analyst)):
    c = get_or_404(db, CompanyProfile, company_id)
    ch = body.model_dump(exclude_unset=True)
    for k, v in ch.items():
        setattr(c, k, v)
        c.field_confidence = {**(c.field_confidence or {}), k: 1.0}
        c.sources = {**(c.sources or {}), k: "manually verified"}
    audit(db, "company.edited", user, "company_profile", c.id, {"fields": list(ch)}, client_ip(request))
    db.commit()
    return {"ok": True}
