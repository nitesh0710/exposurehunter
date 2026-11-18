from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuthorizationStatus, AuthorizedDomain, Method, MonitoringJob, Notification
from app.scanners.scope import scope_problems
from app.services import scan_service
from app.services.audit import audit

INTERVALS = {"daily": timedelta(days=1), "weekly": timedelta(weeks=1), "monthly": timedelta(days=30)}


def next_run(frequency: str, after: datetime | None = None) -> datetime:
    return (after or datetime.now(timezone.utc)) + INTERVALS[frequency]


def due_jobs(db: Session) -> list[MonitoringJob]:
    now = datetime.now(timezone.utc)
    return list(db.scalars(select(MonitoringJob).where(MonitoringJob.enabled, MonitoringJob.next_run_at <= now)).all())


def start_job(db: Session, job: MonitoringJob):
    """Create a monitoring assessment if the domain still allows it. Returns the assessment or None."""
    d = db.get(AuthorizedDomain, job.domain_id)
    now = datetime.now(timezone.utc)
    job.last_run_at = now
    job.next_run_at = next_run(job.frequency, now)
    problems = scope_problems(d, Method.monitoring.value)
    if problems:
        job.last_status = "skipped_scope"
        job.last_changes = problems
        db.add(Notification(kind="scope", title=f"Monitoring skipped for {d.domain}", message="; ".join(problems),
                            link="/domains"))
        audit(db, "monitoring.skipped", None, "monitoring_job", job.id, {"domain": d.domain, "problems": problems})
        return None
    methods = [m for m in d.permitted_methods if m != Method.browser_inspection.value]
    a = scan_service.create_assessment(db, [d], methods, None, name=f"Monitoring {d.domain} {date.today().isoformat()}",
                                       trigger="monitoring")
    job.last_status = "queued"
    return a


def expire_authorizations(db: Session) -> int:
    today = date.today()
    n = 0
    for d in db.scalars(select(AuthorizedDomain).where(AuthorizedDomain.authorization_status == AuthorizationStatus.authorized)).all():
        if d.expiration_date and d.expiration_date < today:
            d.authorization_status = AuthorizationStatus.expired
            db.add(Notification(kind="scope", title=f"Authorization expired: {d.domain}",
                                message="Scans and monitoring are paused until the authorization is renewed.", link="/domains"))
            audit(db, "scope.expired", None, "authorized_domain", d.id, {"domain": d.domain})
            n += 1
        elif d.expiration_date and (d.expiration_date - today).days == 7:
            db.add(Notification(kind="scope", title=f"Authorization for {d.domain} expires in 7 days", link="/domains"))
    return n
