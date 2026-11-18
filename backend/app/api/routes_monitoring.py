import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.common import Pager, enqueue_assessment, get_or_404
from app.core.db import get_db
from app.core.deps import client_ip, require_analyst, require_viewer
from app.models import AuthorizedDomain, Method, MonitoringJob, Notification, User
from app.scanners.scope import scope_problems
from app.services import monitoring
from app.services.audit import audit
from app.services.scan_service import ScopeViolation

router = APIRouter(prefix="/api", tags=["monitoring"])


def job_out(j: MonitoringJob, db: Session) -> dict:
    d = db.get(AuthorizedDomain, j.domain_id)
    return {"id": j.id, "domain_id": j.domain_id, "domain": d.domain if d else None, "frequency": j.frequency, "enabled": j.enabled,
            "next_run_at": j.next_run_at, "last_run_at": j.last_run_at, "last_status": j.last_status, "last_changes": j.last_changes,
            "scope_problems": scope_problems(d, Method.monitoring.value) if d else ["domain removed"]}


class JobIn(BaseModel):
    domain_id: uuid.UUID
    frequency: str = Field(pattern="^(daily|weekly|monthly)$")
    enabled: bool = True


@router.get("/monitoring")
def list_jobs(pager: Pager = Depends(), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    return pager.run(db, select(MonitoringJob).order_by(MonitoringJob.next_run_at), lambda j: job_out(j, db))


@router.post("/monitoring", status_code=201)
def create_job(body: JobIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    d = get_or_404(db, AuthorizedDomain, body.domain_id)
    probs = scope_problems(d, Method.monitoring.value)
    if probs:
        raise HTTPException(403, "Monitoring not permitted: " + "; ".join(probs))
    if db.scalar(select(MonitoringJob).where(MonitoringJob.domain_id == d.id)):
        raise HTTPException(409, "A monitoring job already exists for this domain")
    j = MonitoringJob(domain_id=d.id, frequency=body.frequency, enabled=body.enabled, created_by_id=user.id,
                      next_run_at=monitoring.next_run(body.frequency))
    db.add(j)
    db.flush()
    audit(db, "monitoring.created", user, "monitoring_job", j.id, {"domain": d.domain, "frequency": body.frequency}, client_ip(request))
    db.commit()
    return job_out(j, db)


class JobUpdate(BaseModel):
    frequency: str | None = Field(default=None, pattern="^(daily|weekly|monthly)$")
    enabled: bool | None = None


@router.patch("/monitoring/{job_id}")
def update_job(job_id: uuid.UUID, body: JobUpdate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    j = get_or_404(db, MonitoringJob, job_id)
    if body.frequency:
        j.frequency = body.frequency
        j.next_run_at = monitoring.next_run(body.frequency, j.last_run_at or datetime.now(timezone.utc))
    if body.enabled is not None:
        j.enabled = body.enabled
    audit(db, "monitoring.updated", user, "monitoring_job", j.id, body.model_dump(exclude_unset=True), client_ip(request))
    db.commit()
    return job_out(j, db)


@router.post("/monitoring/{job_id}/run")
def run_now(job_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    j = get_or_404(db, MonitoringJob, job_id)
    try:
        a = monitoring.start_job(db, j)
    except ScopeViolation as e:
        raise HTTPException(403, str(e)) from e
    audit(db, "monitoring.run_now", user, "monitoring_job", j.id, {}, client_ip(request))
    db.commit()
    if a is None:
        raise HTTPException(403, "Monitoring skipped: " + "; ".join(j.last_changes or []))
    enqueue_assessment(a.id)
    return {"assessment_id": a.id}


@router.delete("/monitoring/{job_id}", status_code=204)
def delete_job(job_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    j = get_or_404(db, MonitoringJob, job_id)
    audit(db, "monitoring.deleted", user, "monitoring_job", j.id, {}, client_ip(request))
    db.delete(j)
    db.commit()


# ------------------------------------------------------------------ notifications
@router.get("/notifications")
def list_notifications(unread: bool = False, pager: Pager = Depends(), db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    stmt = select(Notification).order_by(Notification.created_at.desc())
    if unread:
        stmt = stmt.where(Notification.read.is_(False))
    return pager.run(db, stmt, lambda n: {"id": n.id, "kind": n.kind, "title": n.title, "message": n.message, "link": n.link,
                                          "read": n.read, "created_at": n.created_at})


@router.get("/notifications/unread-count")
def unread_count(db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    from sqlalchemy import func

    return {"count": db.scalar(select(func.count()).select_from(Notification).where(Notification.read.is_(False)))}


@router.post("/notifications/read-all")
def read_all(db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    db.execute(update(Notification).where(Notification.read.is_(False)).values(read=True))
    db.commit()
    return {"ok": True}


@router.post("/notifications/{nid}/read")
def read_one(nid: uuid.UUID, db: Session = Depends(get_db), _: User = Depends(require_viewer)):
    n = get_or_404(db, Notification, nid)
    n.read = True
    db.commit()
    return {"ok": True}
