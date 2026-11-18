import smtplib
import ssl
import uuid
from datetime import date, datetime, timezone
from email.message import EmailMessage

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import Pager, get_or_404
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import client_ip, require_analyst, require_viewer
from app.crm import templates
from app.models import (
    SEVERITY_ORDER, AuthorizedDomain, OutreachHistory, OutreachStatus, PIPELINE_ORDER, PipelineStage, Prospect, Report,
    SecurityFinding, Severity, User,
)
from app.models import Organization
from app.models.findings import FindingStatus
from app.services.audit import audit
from app.services.findings import confidence_label

router = APIRouter(prefix="/api", tags=["crm"])
STAGES_REQUIRING_REVIEW = {PipelineStage.disclosure_sent}


def _org_findings(db: Session, org_id) -> tuple[list[SecurityFinding], dict]:
    domains = {d.id: d.domain for d in db.scalars(select(AuthorizedDomain).where(AuthorizedDomain.organization_id == org_id)).all()}
    fs = db.scalars(select(SecurityFinding).where(SecurityFinding.domain_id.in_(list(domains) or [uuid.uuid4()]),
                                                  SecurityFinding.status.notin_([FindingStatus.false_positive, FindingStatus.remediated]))).all()
    return list(fs), domains


def prospect_out(p: Prospect, db: Session) -> dict:
    org = db.get(Organization, p.organization_id)
    fs, domains = _org_findings(db, p.organization_id)
    actionable = [f for f in fs if f.severity != Severity.informational]
    highest = max(actionable, key=lambda f: SEVERITY_ORDER[f.severity]).severity.value if actionable else None
    conf = round(sum(f.confidence for f in actionable) / len(actionable), 2) if actionable else None
    reviewed = sum(1 for f in actionable if f.status in (FindingStatus.confirmed, FindingStatus.accepted_risk))
    return {"id": p.id, "organization_id": p.organization_id, "company_name": org.name if org else None,
            "website": org.website if org else None, "industry": org.industry if org else None, "country": org.country if org else None,
            "domains": sorted(domains.values()), "contact_email": p.contact_email, "security_contact": p.security_contact,
            "finding_count": len(actionable), "highest_severity": highest, "overall_confidence": conf,
            "overall_confidence_label": confidence_label(conf) if conf is not None else None,
            "reviewed_findings": reviewed, "report_status": p.report_status, "outreach_status": p.outreach_status,
            "stage": p.stage.value, "last_contact_date": p.last_contact_date, "follow_up_date": p.follow_up_date,
            "estimated_value": float(p.estimated_value) if p.estimated_value is not None else None, "notes": p.notes,
            "updated_at": p.updated_at}


@router.get("/prospects")
def list_prospects(stage: str | None = None, outreach_status: str | None = None, industry: str | None = None,
                   country: str | None = None, q: str | None = None, pager: Pager = Depends(), db: Session = Depends(get_db),
                   _: User = Depends(require_viewer)):
    stmt = select(Prospect).join(Organization).order_by(Prospect.updated_at.desc())
    if stage:
        stmt = stmt.where(Prospect.stage == PipelineStage(stage))
    if outreach_status:
        stmt = stmt.where(Prospect.outreach_status == outreach_status)
    if industry:
        stmt = stmt.where(Organization.industry == industry)
    if country:
        stmt = stmt.where(Organization.country == country)
    if q:
        stmt = stmt.where(Organization.name.ilike(f"%{q}%") | Prospect.contact_email.ilike(f"%{q}%"))
    return pager.run(db, stmt, lambda p: prospect_out(p, db))


@router.get("/prospects/pipeline")
def pipeline(db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    counts = dict(db.execute(select(Prospect.stage, func.count()).group_by(Prospect.stage)).all())
    return [{"stage": s.value, "count": counts.get(s, 0)} for s in PIPELINE_ORDER]


@router.post("/prospects", status_code=201)
def create_prospect(organization_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    get_or_404(db, Organization, organization_id)
    if db.scalar(select(Prospect).where(Prospect.organization_id == organization_id)):
        raise HTTPException(409, "Prospect already exists for this organization")
    p = Prospect(organization_id=organization_id)
    db.add(p)
    db.flush()
    audit(db, "prospect.created", user, "prospect", p.id, {}, client_ip(request))
    db.commit()
    return prospect_out(p, db)


class ProspectUpdate(BaseModel):
    stage: str | None = None
    contact_email: EmailStr | None = None
    security_contact: str | None = Field(default=None, max_length=1000)
    follow_up_date: date | None = None
    last_contact_date: date | None = None
    estimated_value: float | None = Field(default=None, ge=0, le=10_000_000)
    notes: str | None = Field(default=None, max_length=20000)


@router.patch("/prospects/{prospect_id}")
def update_prospect(prospect_id: uuid.UUID, body: ProspectUpdate, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_analyst)):
    p = get_or_404(db, Prospect, prospect_id)
    ch = body.model_dump(exclude_unset=True)
    if "stage" in ch:
        new = PipelineStage(ch.pop("stage"))
        if new in STAGES_REQUIRING_REVIEW:
            sent = db.scalar(select(func.count()).select_from(OutreachHistory).where(
                OutreachHistory.prospect_id == p.id, OutreachHistory.status == OutreachStatus.sent))
            if not sent:
                raise HTTPException(422, "Mark a disclosure as sent from the Outreach module first (it requires approval)")
        fs, _ = _org_findings(db, p.organization_id)
        if PIPELINE_ORDER.index(new) >= PIPELINE_ORDER.index(PipelineStage.report_prepared) and fs and \
                not any(f.status in (FindingStatus.confirmed, FindingStatus.accepted_risk, FindingStatus.in_review) for f in fs):
            raise HTTPException(422, "Review findings manually (mark at least one confirmed or in review) before moving past manual review")
        p.stage = new
    for k, v in ch.items():
        setattr(p, k, v)
    audit(db, "prospect.updated", user, "prospect", p.id, {k: str(v) for k, v in body.model_dump(exclude_unset=True).items() if k != "notes"},
          client_ip(request))
    db.commit()
    return prospect_out(p, db)


# ------------------------------------------------------------------ outreach
def outreach_out(o: OutreachHistory, db: Session) -> dict:
    p = db.get(Prospect, o.prospect_id)
    org = db.get(Organization, p.organization_id) if p else None
    creator = db.get(User, o.created_by_id) if o.created_by_id else None
    approver = db.get(User, o.approved_by_id) if o.approved_by_id else None
    return {"id": o.id, "prospect_id": o.prospect_id, "company_name": org.name if org else None, "template_type": o.template_type,
            "template_label": templates.TEMPLATE_TYPES.get(o.template_type), "recipient": o.recipient, "subject": o.subject,
            "body": o.body, "status": o.status.value, "created_by": creator.email if creator else None,
            "approved_by": approver.email if approver else None, "approved_at": o.approved_at, "sent_at": o.sent_at,
            "sent_via": o.sent_via, "rejection_reason": o.rejection_reason, "created_at": o.created_at,
            "violations": templates.disclosure_violations(o.template_type, o.body)}


@router.get("/outreach/templates")
def list_templates(_: User = Depends(require_viewer)):
    return [{"type": k, "label": v, "paid_service": k in templates.PAID_TYPES} for k, v in templates.TEMPLATE_TYPES.items()]


@router.get("/outreach")
def list_outreach(status: str | None = None, prospect_id: uuid.UUID | None = None, pager: Pager = Depends(),
                  db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(OutreachHistory).order_by(OutreachHistory.created_at.desc())
    if status:
        stmt = stmt.where(OutreachHistory.status == OutreachStatus(status))
    if prospect_id:
        stmt = stmt.where(OutreachHistory.prospect_id == prospect_id)
    return pager.run(db, stmt, lambda o: outreach_out(o, db))


class DraftIn(BaseModel):
    prospect_id: uuid.UUID
    template_type: str
    recipient: EmailStr | None = None
    recipient_name: str | None = Field(default=None, max_length=200)
    sender_name: str = Field(min_length=1, max_length=200)
    sender_company: str | None = Field(default=None, max_length=200)
    sender_email: EmailStr | None = None
    sender_website: str | None = Field(default=None, max_length=300)


@router.post("/outreach/drafts", status_code=201)
def create_draft(body: DraftIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    if body.template_type not in templates.TEMPLATE_TYPES:
        raise HTTPException(422, "Unknown template type")
    p = get_or_404(db, Prospect, body.prospect_id)
    if body.template_type in templates.PAID_TYPES and PIPELINE_ORDER.index(p.stage) < PIPELINE_ORDER.index(PipelineStage.response_received):
        raise HTTPException(422, "Service proposals can only be drafted after the organization has responded to the disclosure")
    org = db.get(Organization, p.organization_id)
    fs, domains = _org_findings(db, p.organization_id)
    has_report = db.scalar(select(func.count()).select_from(Report).where(Report.organization_id == org.id)) > 0
    subject, text = templates.render(
        body.template_type, org_name=org.name, domains=domains, findings=fs,
        sender=templates.Sender(body.sender_name, body.sender_company, body.sender_email, body.sender_website),
        recipient_name=body.recipient_name, report_available=has_report)
    o = OutreachHistory(prospect_id=p.id, template_type=body.template_type, recipient=body.recipient or p.contact_email,
                        subject=subject, body=text, status=OutreachStatus.draft, created_by_id=user.id)
    db.add(o)
    db.flush()
    audit(db, "outreach.draft_created", user, "outreach", o.id, {"template": body.template_type}, client_ip(request))
    db.commit()
    return outreach_out(o, db)


class DraftEdit(BaseModel):
    subject: str | None = Field(default=None, min_length=1, max_length=500)
    body: str | None = Field(default=None, min_length=1, max_length=50000)
    recipient: EmailStr | None = None


@router.patch("/outreach/{oid}")
def edit_draft(oid: uuid.UUID, body: DraftEdit, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    o = get_or_404(db, OutreachHistory, oid)
    if o.status not in (OutreachStatus.draft, OutreachStatus.rejected):
        raise HTTPException(409, "Only drafts can be edited; approval resets when edited")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(o, k, v)
    o.status = OutreachStatus.draft
    audit(db, "outreach.draft_edited", user, "outreach", o.id, {}, client_ip(request))
    db.commit()
    return outreach_out(o, db)


@router.post("/outreach/{oid}/submit")
def submit(oid: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    o = get_or_404(db, OutreachHistory, oid)
    if o.status != OutreachStatus.draft:
        raise HTTPException(409, "Only drafts can be submitted")
    if not o.recipient:
        raise HTTPException(422, "Add a recipient first")
    o.status = OutreachStatus.pending_approval
    audit(db, "outreach.submitted", user, "outreach", o.id, {}, client_ip(request))
    db.commit()
    return outreach_out(o, db)


class Decision(BaseModel):
    approve: bool
    confirm_reviewed: bool = False  # the approver confirms they read the message and verified the findings
    reason: str | None = Field(default=None, max_length=2000)


@router.post("/outreach/{oid}/decision")
def decide(oid: uuid.UUID, body: Decision, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    o = get_or_404(db, OutreachHistory, oid)
    if o.status != OutreachStatus.pending_approval:
        raise HTTPException(409, "Message is not pending approval")
    if body.approve:
        if not body.confirm_reviewed:
            raise HTTPException(422, "Confirm that you reviewed the message and verified the findings it mentions")
        v = templates.disclosure_violations(o.template_type, o.body)
        if v:
            raise HTTPException(422, f"Disclosure contains coercive or sales wording that must be removed: {', '.join(v)}")
        o.status, o.approved_by_id, o.approved_at = OutreachStatus.approved, user.id, datetime.now(timezone.utc)
        audit(db, "outreach.approved", user, "outreach", o.id, {"self_approved": o.created_by_id == user.id}, client_ip(request))
    else:
        o.status, o.rejection_reason = OutreachStatus.rejected, body.reason
        audit(db, "outreach.rejected", user, "outreach", o.id, {}, client_ip(request))
    db.commit()
    return outreach_out(o, db)


class SendIn(BaseModel):
    via: str = Field(pattern="^(smtp|manual)$")


@router.post("/outreach/{oid}/send")
def send(oid: uuid.UUID, body: SendIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    """Sends ONE approved message to ONE recipient (or records that the user sent it themselves)."""
    o = get_or_404(db, OutreachHistory, oid)
    if o.status != OutreachStatus.approved:
        raise HTTPException(409, "Only approved messages can be sent")
    s = get_settings()
    if body.via == "smtp":
        if not (s.smtp_host and s.smtp_from):
            raise HTTPException(422, "SMTP is not configured; send it from your own mail client and choose 'mark as sent'")
        if not ratelimit_ok(user):
            raise HTTPException(429, "Outreach is limited to 10 messages per hour per user")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = s.smtp_from, o.recipient, o.subject
        msg.set_content(o.body)
        try:
            with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20) as smtp:
                if s.smtp_starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if s.smtp_username:
                    smtp.login(s.smtp_username, s.smtp_password or "")
                smtp.send_message(msg)
        except (smtplib.SMTPException, OSError) as e:
            raise HTTPException(502, f"SMTP send failed: {e}") from e
    o.status, o.sent_at, o.sent_via = OutreachStatus.sent, datetime.now(timezone.utc), body.via
    p = db.get(Prospect, o.prospect_id)
    p.last_contact_date = date.today()
    p.outreach_status = o.template_type
    if o.template_type in ("initial_disclosure", "security_contact_request") and \
            PIPELINE_ORDER.index(p.stage) < PIPELINE_ORDER.index(PipelineStage.disclosure_sent):
        p.stage = PipelineStage.disclosure_sent
    if o.template_type in templates.PAID_TYPES and PIPELINE_ORDER.index(p.stage) < PIPELINE_ORDER.index(PipelineStage.proposal_sent):
        p.stage = PipelineStage.proposal_sent
    audit(db, "outreach.sent", user, "outreach", o.id, {"via": body.via, "template": o.template_type}, client_ip(request))
    db.commit()
    return outreach_out(o, db)


def ratelimit_ok(user: User) -> bool:
    from app.core import ratelimit

    return ratelimit.hit(f"outreach:{user.id}", 10, 3600)
