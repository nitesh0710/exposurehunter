from celery import Celery

from app.core.config import get_settings

s = get_settings()
celery_app = Celery("exposurehunter", broker=s.redis_url, backend=s.redis_url, include=["app.workers.tasks"])
celery_app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=60 * 60,
    task_soft_time_limit=55 * 60,
    timezone="UTC",
    beat_schedule={
        "dispatch-due-monitoring": {"task": "app.workers.tasks.dispatch_due_monitoring", "schedule": 300.0},
        "expire-authorizations": {"task": "app.workers.tasks.expire_authorizations", "schedule": 3600.0},
    },
)
