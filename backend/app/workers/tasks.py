import logging
import uuid

from app.core.db import SessionLocal, session_scope
from app.models import MonitoringJob
from app.services import monitoring, scan_service
from app.workers.celery_app import celery_app

log = logging.getLogger(__name__)


@celery_app.task(name="app.workers.tasks.run_assessment")
def run_assessment(assessment_id: str) -> dict:
    db = SessionLocal()
    try:
        a = scan_service.run_assessment(db, uuid.UUID(assessment_id))
        job = None
        if a.trigger == "monitoring":
            for sc in a.scopes:
                job = db.query(MonitoringJob).filter(MonitoringJob.domain_id == sc.authorized_domain_id).one_or_none()
                if job:
                    job.last_status = a.status.value
                    job.last_changes = (a.summary or {}).get("changes", [])[:50]
                    job.last_scanned_at = a.completed_at
            db.commit()
        return {"id": str(a.id), "status": a.status.value}
    finally:
        db.close()


@celery_app.task(name="app.workers.tasks.dispatch_due_monitoring")
def dispatch_due_monitoring() -> int:
    started = []
    with session_scope() as db:
        for job in monitoring.due_jobs(db):
            a = monitoring.start_job(db, job)
            if a:
                started.append(str(a.id))
    for aid in started:
        run_assessment.delay(aid)
    return len(started)


@celery_app.task(name="app.workers.tasks.expire_authorizations")
def expire_authorizations() -> int:
    with session_scope() as db:
        return monitoring.expire_authorizations(db)
