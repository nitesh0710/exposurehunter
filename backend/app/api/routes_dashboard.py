from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Date, cast, func, or_, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.deps import require_viewer
from app.models import (
    APIEndpoint, Assessment, AssessmentStatus, AuditLog, AuthorizationStatus, AuthorizedDomain, Classification, CompanyProfile,
    FindingStatus, Organization, OutreachHistory, OutreachStatus, PIPELINE_ORDER, PipelineStage, Prospect, Report,
    SecurityFinding, Severity, User,
)

router = APIRouter(prefix="/api", tags=["dashboard"])
OPEN = [FindingStatus.open, FindingStatus.in_review, FindingStatus.confirmed]


@router.get("/dashboard")
def dashboard(days: int = Query(30, ge=7, le=365), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    def count(stmt) -> int:
        return db.scalar(select(func.count()).select_from(stmt.subquery())) or 0

    open_f = select(SecurityFinding).where(SecurityFinding.status.in_(OPEN))
    cards = {
        "authorized_domains": count(select(AuthorizedDomain.id).where(AuthorizedDomain.authorization_status == AuthorizationStatus.authorized)),
        "websites_analyzed": count(select(AuthorizedDomain.id).where(AuthorizedDomain.last_scanned_at.is_not(None))),
        "potential_exposures": count(open_f.where(SecurityFinding.classification.in_(
            [Classification.potential_exposure, Classification.unverified_indicator]))),
        "confirmed_misconfigurations": count(open_f.where(SecurityFinding.classification == Classification.confirmed_misconfiguration)),
        "high_severity": count(open_f.where(SecurityFinding.severity.in_([Severity.high, Severity.critical]))),
        "medium_severity": count(open_f.where(SecurityFinding.severity == Severity.medium)),
        "pending_reviews": count(select(SecurityFinding.id).where(SecurityFinding.status == FindingStatus.open,
                                                                  SecurityFinding.severity != Severity.informational)),
        "reports_generated": count(select(Report.id)),
        "companies_contacted": count(select(OutreachHistory.prospect_id).where(OutreachHistory.status == OutreachStatus.sent).distinct()),
        "authorized_engagements": count(select(Prospect.id).where(Prospect.stage.in_(
            [PipelineStage.assessment_authorized, PipelineStage.proposal_sent, PipelineStage.remediation_in_progress]))),
    }
    sev = dict(db.execute(select(SecurityFinding.severity, func.count()).where(SecurityFinding.status.in_(OPEN))
                          .group_by(SecurityFinding.severity)).all())
    cat = db.execute(select(SecurityFinding.category, func.count()).where(SecurityFinding.status.in_(OPEN))
                     .group_by(SecurityFinding.category).order_by(func.count().desc())).all()
    since = datetime.now(timezone.utc) - timedelta(days=days)
    scans = dict(db.execute(select(cast(Assessment.completed_at, Date), func.count())
                            .where(Assessment.status == AssessmentStatus.completed, Assessment.completed_at >= since)
                            .group_by(cast(Assessment.completed_at, Date))).all())
    new_f = dict(db.execute(select(cast(SecurityFinding.first_seen_at, Date), func.count())
                            .where(SecurityFinding.first_seen_at >= since, SecurityFinding.severity != Severity.informational)
                            .group_by(cast(SecurityFinding.first_seen_at, Date))).all())
    resolved = dict(db.execute(select(cast(SecurityFinding.resolved_at, Date), func.count())
                               .where(SecurityFinding.resolved_at >= since).group_by(cast(SecurityFinding.resolved_at, Date))).all())
    timeline = []
    for i in range(days, -1, -1):
        d = date.today() - timedelta(days=i)
        timeline.append({"date": d.isoformat(), "assessments": scans.get(d, 0), "new_exposures": new_f.get(d, 0), "resolved": resolved.get(d, 0)})
    pipeline = dict(db.execute(select(Prospect.stage, func.count()).group_by(Prospect.stage)).all())
    status = dict(db.execute(select(SecurityFinding.status, func.count()).where(SecurityFinding.severity != Severity.informational)
                             .group_by(SecurityFinding.status)).all())
    recent = db.scalars(select(AuditLog).where(AuditLog.action.notin_(["auth.login", "auth.logout", "report.downloaded"]))
                        .order_by(AuditLog.created_at.desc()).limit(12)).all()
    return {
        "cards": cards,
        "by_severity": [{"severity": s.value, "count": sev.get(s, 0)} for s in [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.informational]],
        "by_category": [{"category": c, "count": n} for c, n in cat],
        "timeline": timeline,
        "pipeline": [{"stage": s.value, "count": pipeline.get(s, 0)} for s in PIPELINE_ORDER],
        "remediation": [{"status": s.value, "count": status.get(s, 0)} for s in FindingStatus],
        "recent_activity": [{"id": r.id, "created_at": r.created_at, "user_email": r.user_email, "action": r.action,
                             "entity_type": r.entity_type, "details": r.details} for r in recent],
    }


@router.get("/search")
def search(q: str = Query(..., min_length=2, max_length=200), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    like = f"%{q}%"
    out = []
    for d in db.scalars(select(AuthorizedDomain).where(AuthorizedDomain.domain.ilike(like)).limit(8)):
        out.append({"type": "domain", "id": d.id, "label": d.domain, "sub": d.authorization_status.value, "href": f"/domains/{d.id}"})
    for o in db.scalars(select(Organization).where(Organization.name.ilike(like)).limit(8)):
        out.append({"type": "company", "id": o.id, "label": o.name, "sub": o.industry or "", "href": f"/companies?org={o.id}"})
    for c in db.scalars(select(CompanyProfile).where(or_(CompanyProfile.business_email.ilike(like))).limit(5)):
        out.append({"type": "contact", "id": c.id, "label": c.business_email, "sub": c.company_name or "", "href": "/companies"})
    for e in db.scalars(select(APIEndpoint).where(APIEndpoint.value.ilike(like)).limit(8)):
        out.append({"type": "endpoint", "id": e.id, "label": e.value[:120], "sub": e.endpoint_type, "href": f"/api-exposure?q={q}"})
    for f in db.scalars(select(SecurityFinding).where(or_(SecurityFinding.title.ilike(like), SecurityFinding.check_id.ilike(like),
                                                          SecurityFinding.category.ilike(like))).limit(10)):
        out.append({"type": "finding", "id": f.id, "label": f.title, "sub": f"{f.severity.value} · {f.status.value}", "href": f"/findings/{f.id}"})
    sev = q.lower().strip()
    if sev in {s.value for s in Severity}:
        out.insert(0, {"type": "filter", "id": sev, "label": f"All {sev} findings", "sub": "severity", "href": f"/findings?severity={sev}"})
    if sev in {s.value for s in PipelineStage} or sev.replace(" ", "_") in {s.value for s in PipelineStage}:
        st = sev.replace(" ", "_")
        out.insert(0, {"type": "filter", "id": st, "label": f"Prospects in {st.replace('_', ' ')}", "sub": "assessment status", "href": f"/prospects?stage={st}"})
    techs = db.scalars(select(AuthorizedDomain).where(AuthorizedDomain.profile["technologies"].astext.ilike(like)).limit(8)).all()
    for d in techs:
        out.append({"type": "technology", "id": d.id, "label": d.domain, "sub": ", ".join((d.profile or {}).get("technologies", [])[:4]),
                    "href": f"/domains/{d.id}"})
    return out[:50]


@router.get("/filters/options")
def filter_options(db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    inds = sorted({x for x in db.scalars(select(Organization.industry).where(Organization.industry.is_not(None)).distinct())})
    ctry = sorted({x for x in db.scalars(select(Organization.country).where(Organization.country.is_not(None)).distinct())})
    cats = sorted({x for x in db.scalars(select(SecurityFinding.category).distinct())})
    return {"industries": inds, "countries": ctry, "categories": cats, "severities": [s.value for s in Severity],
            "classifications": [c.value for c in Classification], "statuses": [s.value for s in FindingStatus],
            "pipeline_stages": [s.value for s in PIPELINE_ORDER],
            "outreach_statuses": ["not_contacted"] + [t for t in ("initial_disclosure", "security_contact_request", "follow_up",
                                                                  "report_cover_letter", "assessment_proposal", "remediation_proposal")]}
