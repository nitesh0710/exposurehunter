import csv
import io
import uuid
from datetime import date

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.common import Pager, enqueue_assessment, get_or_404
from app.core.db import get_db
from app.core.deps import client_ip, require_analyst, require_viewer
from app.models import (
    Assessment, AssessmentStatus, AuthorizationBasis, AuthorizationStatus, AuthorizedDomain, Method, Organization, User,
)
from app.scanners.scope import ScopeError, normalize_domain, scope_problems
from app.schemas.common import DomainIn, DomainOut, DomainUpdate, OrganizationIn, OrganizationOut
from app.services.audit import audit
from app.services.scan_service import ScopeViolation, create_assessment

router = APIRouter(prefix="/api", tags=["scope"])
VALID_METHODS = {m.value for m in Method}


def domain_out(d: AuthorizedDomain) -> dict:
    out = DomainOut.model_validate(d).model_dump()
    out["organization_name"] = d.organization.name if d.organization else None
    probs = scope_problems(d, Method.passive_http.value)
    out["scope_valid"], out["scope_problems"] = not probs, probs
    return out


# ------------------------------------------------------------------ organizations
@router.get("/organizations")
def list_orgs(q: str | None = None, industry: str | None = None, country: str | None = None, pager: Pager = Depends(),
              db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(Organization).order_by(Organization.name)
    if q:
        stmt = stmt.where(Organization.name.ilike(f"%{q}%"))
    if industry:
        stmt = stmt.where(Organization.industry == industry)
    if country:
        stmt = stmt.where(Organization.country == country)
    return pager.run(db, stmt, lambda o: {**OrganizationOut.model_validate(o).model_dump(), "domain_count": len(o.domains)})


@router.post("/organizations", status_code=201)
def create_org(body: OrganizationIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    o = Organization(**body.model_dump())
    db.add(o)
    db.flush()
    audit(db, "organization.created", user, "organization", o.id, {"name": o.name}, client_ip(request))
    db.commit()
    return OrganizationOut.model_validate(o)


@router.get("/organizations/{org_id}")
def get_org(org_id: uuid.UUID, db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    o = get_or_404(db, Organization, org_id)
    return {**OrganizationOut.model_validate(o).model_dump(), "domains": [domain_out(d) for d in o.domains]}


@router.patch("/organizations/{org_id}")
def update_org(org_id: uuid.UUID, body: OrganizationIn, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_analyst)):
    o = get_or_404(db, Organization, org_id)
    for k, v in body.model_dump().items():
        setattr(o, k, v)
    audit(db, "organization.updated", user, "organization", o.id, {"name": o.name}, client_ip(request))
    db.commit()
    return OrganizationOut.model_validate(o)


@router.delete("/organizations/{org_id}", status_code=204)
def delete_org(org_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    o = get_or_404(db, Organization, org_id)
    audit(db, "organization.deleted", user, "organization", o.id, {"name": o.name}, client_ip(request))
    db.delete(o)
    db.commit()


# ------------------------------------------------------------------ domains / scope
def _validate_domain_fields(data: dict) -> None:
    bad = set(data.get("permitted_methods") or []) - VALID_METHODS
    if bad:
        raise HTTPException(422, f"Unknown methods: {', '.join(sorted(bad))}")
    if data.get("authorization_status") == "authorized":
        missing = [k for k in ("authorization_date", "expiration_date", "authorization_reference", "authorized_by") if not data.get(k)]
        if missing:
            raise HTTPException(422, f"To mark a domain authorized, record: {', '.join(missing)}")
        if data["expiration_date"] < data["authorization_date"]:
            raise HTTPException(422, "Expiration date is before the authorization date")
    if "browser_inspection" in (data.get("permitted_methods") or []) and data.get("authorization_basis") == "vdp_or_bug_bounty":
        raise HTTPException(422, "Browser inspection requires written owner authorization or an own asset")


@router.get("/domains")
def list_domains(q: str | None = None, status: str | None = None, organization_id: uuid.UUID | None = None,
                 pager: Pager = Depends(), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(AuthorizedDomain).order_by(AuthorizedDomain.domain)
    if q:
        stmt = stmt.where(AuthorizedDomain.domain.ilike(f"%{q}%"))
    if status:
        stmt = stmt.where(AuthorizedDomain.authorization_status == AuthorizationStatus(status))
    if organization_id:
        stmt = stmt.where(AuthorizedDomain.organization_id == organization_id)
    return pager.run(db, stmt, domain_out)


@router.post("/domains", status_code=201)
def add_domain(body: DomainIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    get_or_404(db, Organization, body.organization_id)
    try:
        name = normalize_domain(body.domain)
    except ScopeError as e:
        raise HTTPException(422, str(e)) from e
    data = body.model_dump()
    data["domain"] = name
    _validate_domain_fields(data)
    if db.scalar(select(AuthorizedDomain).where(AuthorizedDomain.domain == name)):
        raise HTTPException(409, f"{name} is already in scope")
    data["authorization_status"] = AuthorizationStatus(data["authorization_status"])
    data["authorization_basis"] = AuthorizationBasis(data["authorization_basis"])
    d = AuthorizedDomain(**data)
    db.add(d)
    db.flush()
    audit(db, "scope.domain_added", user, "authorized_domain", d.id,
          {"domain": name, "status": d.authorization_status.value, "basis": d.authorization_basis.value,
           "methods": d.permitted_methods, "expires": str(d.expiration_date)}, client_ip(request))
    db.commit()
    db.refresh(d)
    return domain_out(d)


class BulkDomains(BaseModel):
    organization_id: uuid.UUID
    domains: list[str] = Field(min_length=1, max_length=500)
    authorization_basis: str = Field(pattern="^(owner_written_authorization|vdp_or_bug_bounty|own_asset)$")
    authorization_reference: str | None = None
    authorized_by: str | None = None
    authorization_date: date | None = None
    expiration_date: date | None = None
    permitted_methods: list[str] = Field(default_factory=lambda: ["passive_http"])
    authorization_status: str = Field(default="pending", pattern="^(pending|authorized)$")


@router.post("/domains/bulk")
def add_domains_bulk(body: BulkDomains, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    """Add several URLs/domains at once (from a textarea or parsed CSV). All share one authorization record."""
    get_or_404(db, Organization, body.organization_id)
    data = body.model_dump(exclude={"domains", "organization_id"})
    _validate_domain_fields(data)
    added, skipped = [], []
    for raw in body.domains:
        try:
            name = normalize_domain(raw)
        except ScopeError as e:
            skipped.append({"input": raw[:200], "reason": str(e)})
            continue
        if db.scalar(select(AuthorizedDomain).where(AuthorizedDomain.domain == name)) or name in added:
            skipped.append({"input": raw[:200], "reason": "already in scope"})
            continue
        db.add(AuthorizedDomain(organization_id=body.organization_id, domain=name,
                                authorization_status=AuthorizationStatus(body.authorization_status),
                                authorization_basis=AuthorizationBasis(body.authorization_basis),
                                authorization_reference=body.authorization_reference, authorized_by=body.authorized_by,
                                authorization_date=body.authorization_date, expiration_date=body.expiration_date,
                                permitted_methods=body.permitted_methods))
        added.append(name)
    audit(db, "scope.domains_bulk_added", user, "organization", body.organization_id,
          {"added": added, "skipped": len(skipped), "status": body.authorization_status}, client_ip(request))
    db.commit()
    return {"added": added, "skipped": skipped}


@router.post("/domains/import-csv")
async def import_csv(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db),
                     user: User = Depends(require_analyst)):
    """CSV columns: organization, domain, authorization_basis, authorized_by, authorization_reference,
    authorization_date, expiration_date, permitted_methods (semicolon-separated), status, include_subdomains."""
    raw = await file.read(2_000_001)
    if len(raw) > 2_000_000:
        raise HTTPException(413, "CSV larger than 2 MB")
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig", errors="replace")))
    added, skipped = [], []
    orgs: dict[str, Organization] = {}
    for i, row in enumerate(reader, 2):
        row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        try:
            name = normalize_domain(row.get("domain", ""))
            basis = AuthorizationBasis(row.get("authorization_basis") or "owner_written_authorization")
            status = AuthorizationStatus(row.get("status") or "pending")
            methods = [m.strip() for m in (row.get("permitted_methods") or "passive_http").split(";") if m.strip()]
            data = {"permitted_methods": methods, "authorization_status": status.value, "authorization_basis": basis.value,
                    "authorization_date": date.fromisoformat(row["authorization_date"]) if row.get("authorization_date") else None,
                    "expiration_date": date.fromisoformat(row["expiration_date"]) if row.get("expiration_date") else None,
                    "authorization_reference": row.get("authorization_reference") or None,
                    "authorized_by": row.get("authorized_by") or None}
            _validate_domain_fields(data)
        except (ScopeError, ValueError, HTTPException) as e:
            skipped.append({"line": i, "reason": getattr(e, "detail", None) or str(e)})
            continue
        if db.scalar(select(AuthorizedDomain).where(AuthorizedDomain.domain == name)) or name in added:
            skipped.append({"line": i, "reason": f"{name} already in scope"})
            continue
        oname = row.get("organization") or name
        org = orgs.get(oname) or db.scalar(select(Organization).where(Organization.name == oname))
        if not org:
            org = Organization(name=oname, website=f"https://{name}")
            db.add(org)
            db.flush()
        orgs[oname] = org
        db.add(AuthorizedDomain(organization_id=org.id, domain=name, include_subdomains=row.get("include_subdomains", "").lower() in ("1", "true", "yes"),
                                authorization_status=status, authorization_basis=basis,
                                authorization_reference=data["authorization_reference"], authorized_by=data["authorized_by"],
                                authorization_date=data["authorization_date"], expiration_date=data["expiration_date"],
                                permitted_methods=methods))
        added.append(name)
    audit(db, "scope.csv_imported", user, None, None, {"added": len(added), "skipped": len(skipped), "file": file.filename}, client_ip(request))
    db.commit()
    return {"added": added, "skipped": skipped}


@router.get("/domains/{domain_id}")
def get_domain(domain_id: uuid.UUID, db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    d = get_or_404(db, AuthorizedDomain, domain_id)
    out = domain_out(d)
    out["method_checks"] = {m.value: scope_problems(d, m.value) for m in Method}
    return out


@router.patch("/domains/{domain_id}")
def update_domain(domain_id: uuid.UUID, body: DomainUpdate, request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_analyst)):
    d = get_or_404(db, AuthorizedDomain, domain_id)
    changes = body.model_dump(exclude_unset=True)
    merged = {k: getattr(d, k) for k in ("authorization_date", "expiration_date", "authorization_reference", "authorized_by",
                                         "permitted_methods")}
    merged["authorization_status"] = d.authorization_status.value
    merged["authorization_basis"] = d.authorization_basis.value
    merged.update(changes)
    _validate_domain_fields(merged)
    for k, v in changes.items():
        if k == "authorization_status":
            v = AuthorizationStatus(v)
        elif k == "authorization_basis":
            v = AuthorizationBasis(v)
        setattr(d, k, v)
    audit(db, "scope.domain_updated", user, "authorized_domain", d.id, {"domain": d.domain, **{k: str(v) for k, v in changes.items()}},
          client_ip(request))
    db.commit()
    return domain_out(d)


@router.delete("/domains/{domain_id}", status_code=204)
def delete_domain(domain_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    d = get_or_404(db, AuthorizedDomain, domain_id)
    audit(db, "scope.domain_removed", user, "authorized_domain", d.id, {"domain": d.domain}, client_ip(request))
    db.delete(d)
    db.commit()


# ------------------------------------------------------------------ assessments
class AssessmentIn(BaseModel):
    domain_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    methods: list[str] = Field(default_factory=lambda: ["passive_http"])
    name: str | None = Field(default=None, max_length=300)


def assessment_out(a: Assessment) -> dict:
    return {"id": a.id, "organization_id": a.organization_id, "organization_name": a.organization.name if a.organization else None,
            "name": a.name, "status": a.status.value, "trigger": a.trigger, "requested_methods": a.requested_methods,
            "started_at": a.started_at, "completed_at": a.completed_at, "created_at": a.created_at, "summary": a.summary,
            "error": a.error, "domains": [s.domain for s in a.scopes]}


@router.post("/assessments", status_code=201)
def start_assessment(body: AssessmentIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    bad = set(body.methods) - VALID_METHODS
    if bad:
        raise HTTPException(422, f"Unknown methods: {', '.join(sorted(bad))}")
    domains = [get_or_404(db, AuthorizedDomain, i) for i in body.domain_ids]
    try:
        a = create_assessment(db, domains, body.methods, user, body.name)
    except ScopeViolation as e:
        audit(db, "assessment.rejected_scope", user, None, None, {"domains": [d.domain for d in domains], "reason": str(e)[:1000]},
              client_ip(request))
        db.commit()
        raise HTTPException(403, f"Scope check failed: {e}") from e
    db.commit()
    enqueue_assessment(a.id)
    return assessment_out(a)


@router.get("/assessments")
def list_assessments(status: str | None = None, organization_id: uuid.UUID | None = None, pager: Pager = Depends(),
                     db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(Assessment).order_by(Assessment.created_at.desc())
    if status:
        stmt = stmt.where(Assessment.status == AssessmentStatus(status))
    if organization_id:
        stmt = stmt.where(Assessment.organization_id == organization_id)
    return pager.run(db, stmt, assessment_out)


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: uuid.UUID, db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    a = get_or_404(db, Assessment, assessment_id)
    out = assessment_out(a)
    out["log"] = a.log
    out["scopes"] = [{"domain": s.domain, "methods": s.methods, "basis": s.authorization_basis, "reference": s.authorization_reference,
                      "expiration_date": s.expiration_date, "result": s.result} for s in a.scopes]
    return out


@router.get("/scope/check")
def check_url_in_scope(url: str = Query(..., max_length=2048), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    """Tells the UI whether a URL's host is covered by an authorized scope entry."""
    try:
        host = normalize_domain(url)
    except ScopeError as e:
        return {"in_scope": False, "reason": str(e)}
    cands = db.scalars(select(AuthorizedDomain).where(or_(AuthorizedDomain.domain == host,
                                                          AuthorizedDomain.include_subdomains.is_(True)))).all()
    for d in cands:
        if host == d.domain or (d.include_subdomains and host.endswith("." + d.domain)):
            probs = scope_problems(d, Method.passive_http.value)
            return {"in_scope": not probs, "domain": d.domain, "problems": probs}
    return {"in_scope": False, "reason": "not in any authorized scope"}
