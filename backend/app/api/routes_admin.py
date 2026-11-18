import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.common import Pager, get_or_404
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import client_ip, require_admin, require_viewer
from app.models import AuditLog, SecretRule, Severity, User
from app.scanners.secrets.detector import compile_rules, scan_text
from app.services.audit import audit

router = APIRouter(prefix="/api", tags=["admin"])


def rule_out(r: SecretRule) -> dict:
    return {"id": r.id, "rule_id": r.rule_id, "name": r.name, "category": r.category, "pattern": r.pattern,
            "secret_group": r.secret_group, "min_entropy": r.min_entropy, "base_confidence": r.base_confidence,
            "severity": r.severity.value, "publishable": r.publishable, "remediation": r.remediation, "enabled": r.enabled,
            "builtin": r.builtin}


@router.get("/settings/rules")
def list_rules(db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    return [rule_out(r) for r in db.scalars(select(SecretRule).order_by(SecretRule.category, SecretRule.name)).all()]


class RuleIn(BaseModel):
    rule_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,79}$")
    name: str = Field(min_length=3, max_length=200)
    category: str = Field(min_length=2, max_length=60)
    pattern: str = Field(min_length=4, max_length=2000)
    secret_group: int = Field(default=0, ge=-1, le=9)
    min_entropy: float = Field(default=0.0, ge=0, le=8)
    base_confidence: float = Field(default=0.6, ge=0.05, le=0.99)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low|informational)$")
    publishable: bool = False
    remediation: str = Field(default="", max_length=4000)
    enabled: bool = True


def _check_pattern(p: str) -> None:
    try:
        re.compile(p)
    except re.error as e:
        raise HTTPException(422, f"Invalid regular expression: {e}") from e
    if re.search(r"\((?:[^()]*[+*])\)[+*]", p):
        raise HTTPException(422, "Nested quantifiers are not allowed (catastrophic backtracking risk)")


@router.post("/settings/rules", status_code=201)
def create_rule(body: RuleIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    _check_pattern(body.pattern)
    if db.scalar(select(SecretRule).where(SecretRule.rule_id == body.rule_id)):
        raise HTTPException(409, "rule_id already exists")
    r = SecretRule(**{**body.model_dump(), "severity": Severity(body.severity)}, builtin=False)
    db.add(r)
    db.flush()
    audit(db, "rule.created", user, "secret_rule", r.id, {"rule_id": r.rule_id}, client_ip(request))
    db.commit()
    return rule_out(r)


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    base_confidence: float | None = Field(default=None, ge=0.05, le=0.99)
    min_entropy: float | None = Field(default=None, ge=0, le=8)
    severity: str | None = Field(default=None, pattern="^(critical|high|medium|low|informational)$")
    pattern: str | None = Field(default=None, min_length=4, max_length=2000)


@router.patch("/settings/rules/{rid}")
def update_rule(rid: uuid.UUID, body: RuleUpdate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    r = get_or_404(db, SecretRule, rid)
    ch = body.model_dump(exclude_unset=True)
    if "pattern" in ch:
        if r.builtin:
            raise HTTPException(422, "Built-in patterns cannot be edited; disable the rule and add a custom one")
        _check_pattern(ch["pattern"])
    for k, v in ch.items():
        setattr(r, k, Severity(v) if k == "severity" else v)
    audit(db, "rule.updated", user, "secret_rule", r.id, {k: str(v) for k, v in ch.items()}, client_ip(request))
    db.commit()
    return rule_out(r)


@router.delete("/settings/rules/{rid}", status_code=204)
def delete_rule(rid: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    r = get_or_404(db, SecretRule, rid)
    if r.builtin:
        raise HTTPException(422, "Built-in rules can be disabled but not deleted")
    audit(db, "rule.deleted", user, "secret_rule", r.id, {"rule_id": r.rule_id}, client_ip(request))
    db.delete(r)
    db.commit()


class RuleTest(BaseModel):
    sample: str = Field(min_length=1, max_length=20000)


@router.post("/settings/rules/test")
def test_rules(body: RuleTest, db: Session = Depends(get_db), _: User = Depends(require_admin)):
    """Run enabled rules against pasted SYNTHETIC text. Results are redacted; nothing is stored."""
    rules = compile_rules([rule_out(r) | {"severity": r.severity.value} for r in db.scalars(select(SecretRule).where(SecretRule.enabled)).all()])
    return [{"rule_id": m.rule_id, "name": m.name, "redacted": m.redacted, "confidence": m.confidence, "line": m.line_number,
             "context": m.redacted_context} for m in scan_text(body.sample, "rule-test", rules)]


@router.get("/settings/system")
def system_info(_: User = Depends(require_viewer)):
    s = get_settings()
    return {"app_name": s.app_name, "environment": s.environment, "smtp_configured": bool(s.smtp_host and s.smtp_from),
            "scanner": {"user_agent": s.scanner_user_agent, "timeout_seconds": s.scanner_timeout_seconds,
                        "max_response_bytes": s.scanner_max_response_bytes, "max_pages": s.scanner_max_pages,
                        "max_scripts": s.scanner_max_scripts, "default_requests_per_minute": s.scanner_default_requests_per_minute,
                        "allowed_ports": s.scanner_allowed_ports, "private_allowlist": s.scanner_private_allowlist},
            "session_ttl_hours": s.session_ttl_hours}


# ------------------------------------------------------------------ audit logs
@router.get("/audit-logs")
def list_audit(action: str | None = None, entity_type: str | None = None, user_email: str | None = None, q: str | None = None,
               date_from: str | None = None, date_to: str | None = None, pager: Pager = Depends(), db: Session = Depends(get_db),
               _: User = Depends(require_admin)):
    from datetime import datetime, timezone

    stmt = select(AuditLog).order_by(AuditLog.created_at.desc())
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"{action}%"))
    if entity_type:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if user_email:
        stmt = stmt.where(AuditLog.user_email.ilike(f"%{user_email}%"))
    if q:
        stmt = stmt.where(or_(AuditLog.action.ilike(f"%{q}%"), AuditLog.entity_id.ilike(f"%{q}%")))
    if date_from:
        stmt = stmt.where(AuditLog.created_at >= datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc))
    if date_to:
        stmt = stmt.where(AuditLog.created_at <= datetime.fromisoformat(date_to + "T23:59:59").replace(tzinfo=timezone.utc))
    return pager.run(db, stmt, lambda a: {"id": a.id, "created_at": a.created_at, "user_email": a.user_email, "action": a.action,
                                          "entity_type": a.entity_type, "entity_id": a.entity_id, "details": a.details,
                                          "ip_address": a.ip_address})
