from typing import Any

from fastapi import HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session


class Pager:
    def __init__(self, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200)):
        self.page, self.page_size = page, page_size

    def run(self, db: Session, stmt, mapper=None) -> dict[str, Any]:
        total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
        rows = db.execute(stmt.limit(self.page_size).offset((self.page - 1) * self.page_size)).scalars().all()
        return {"items": [mapper(r) if mapper else r for r in rows], "total": total, "page": self.page, "page_size": self.page_size}


def get_or_404(db: Session, model, id_):
    obj = db.get(model, id_)
    if obj is None:
        raise HTTPException(404, f"{model.__name__} not found")
    return obj


def enqueue_assessment(assessment_id) -> None:
    from app.workers.tasks import run_assessment

    run_assessment.delay(str(assessment_id))
