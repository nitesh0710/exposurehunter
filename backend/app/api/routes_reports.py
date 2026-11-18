import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import Pager, get_or_404
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import client_ip, require_analyst, require_viewer
from app.models import Assessment, Organization, PIPELINE_ORDER, PipelineStage, Prospect, Report, User
from app.reports import generator
from app.services.audit import audit

router = APIRouter(prefix="/api/reports", tags=["reports"])
FORMATS = {"pdf": "application/pdf", "html": "text/html", "json": "application/json", "csv": "text/csv"}


def report_out(r: Report, db: Session) -> dict:
    org = db.get(Organization, r.organization_id)
    return {"id": r.id, "organization_id": r.organization_id, "organization_name": org.name if org else None,
            "assessment_id": r.assessment_id, "title": r.title, "status": r.status, "formats": sorted((r.files or {}).keys()),
            "finding_count": r.finding_count, "highest_severity": r.highest_severity, "include_informational": r.include_informational,
            "researcher_name": r.researcher_name, "created_at": r.created_at, "updated_at": r.updated_at}


class ReportIn(BaseModel):
    organization_id: uuid.UUID
    assessment_id: uuid.UUID | None = None
    title: str = Field(min_length=1, max_length=300)
    formats: list[str] = Field(default_factory=lambda: ["pdf", "html", "json", "csv"])
    include_informational: bool = True
    researcher_name: str | None = Field(default=None, max_length=200)


@router.get("")
def list_reports(organization_id: uuid.UUID | None = None, pager: Pager = Depends(), db: Session = Depends(get_db),
                 _: User = Depends(require_viewer)):
    stmt = select(Report).order_by(Report.created_at.desc())
    if organization_id:
        stmt = stmt.where(Report.organization_id == organization_id)
    return pager.run(db, stmt, lambda r: report_out(r, db))


@router.post("", status_code=201)
def create_report(body: ReportIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    get_or_404(db, Organization, body.organization_id)
    if body.assessment_id:
        a = get_or_404(db, Assessment, body.assessment_id)
        if a.organization_id != body.organization_id:
            raise HTTPException(422, "Assessment belongs to another organization")
    bad = set(body.formats) - set(FORMATS)
    if bad:
        raise HTTPException(422, f"Unsupported formats: {', '.join(bad)}")
    r = Report(organization_id=body.organization_id, assessment_id=body.assessment_id, title=body.title,
               include_informational=body.include_informational, generated_by_id=user.id, researcher_name=body.researcher_name)
    db.add(r)
    db.flush()
    generator.generate(db, r, body.formats)
    p = db.scalar(select(Prospect).where(Prospect.organization_id == r.organization_id))
    if p:
        p.report_status = "draft"
        if PIPELINE_ORDER.index(p.stage) < PIPELINE_ORDER.index(PipelineStage.report_prepared) and r.finding_count:
            p.stage = PipelineStage.report_prepared
    audit(db, "report.generated", user, "report", r.id, {"formats": body.formats, "findings": r.finding_count}, client_ip(request))
    db.commit()
    return report_out(r, db)


@router.post("/{report_id}/regenerate")
def regenerate(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    r = get_or_404(db, Report, report_id)
    generator.generate(db, r, list((r.files or {}).keys()) or list(FORMATS))
    audit(db, "report.regenerated", user, "report", r.id, {}, client_ip(request))
    db.commit()
    return report_out(r, db)


class ReportStatus(BaseModel):
    status: str = Field(pattern="^(draft|final)$")


@router.patch("/{report_id}")
def set_status(report_id: uuid.UUID, body: ReportStatus, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_analyst)):
    r = get_or_404(db, Report, report_id)
    r.status = body.status
    p = db.scalar(select(Prospect).where(Prospect.organization_id == r.organization_id))
    if p:
        p.report_status = body.status
    audit(db, "report.status", user, "report", r.id, {"status": body.status}, client_ip(request))
    db.commit()
    return report_out(r, db)


@router.get("/{report_id}/download/{fmt}")
def download(report_id: uuid.UUID, fmt: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_viewer)):
    r = get_or_404(db, Report, report_id)
    path = (r.files or {}).get(fmt)
    root = os.path.realpath(get_settings().reports_dir)
    if not path or not os.path.realpath(path).startswith(root + os.sep) or not os.path.exists(path):
        raise HTTPException(404, "File not available; regenerate the report")
    audit(db, "report.downloaded", user, "report", r.id, {"format": fmt}, client_ip(request))
    db.commit()
    inline = fmt in ("pdf",) and request.query_params.get("inline") == "1"
    return FileResponse(path, media_type=FORMATS[fmt], filename=os.path.basename(path),
                        content_disposition_type="inline" if inline else "attachment")


@router.delete("/{report_id}", status_code=204)
def delete_report(report_id: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    r = get_or_404(db, Report, report_id)
    root = os.path.realpath(get_settings().reports_dir)
    for p in (r.files or {}).values():
        if os.path.realpath(p).startswith(root + os.sep) and os.path.exists(p):
            os.remove(p)
    audit(db, "report.deleted", user, "report", r.id, {"title": r.title}, client_ip(request))
    db.delete(r)
    db.commit()
