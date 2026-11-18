import enum
import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Enum, Float, ForeignKey, Integer, Numeric, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, IdTimestampMixin


class CompanyProfile(IdTimestampMixin, Base):
    __tablename__ = "company_profiles"

    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    domain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), unique=True
    )
    company_name: Mapped[str | None] = mapped_column(String(300), index=True)
    website: Mapped[str | None] = mapped_column(String(500))
    industry: Mapped[str | None] = mapped_column(String(120), index=True)
    description: Mapped[str | None] = mapped_column(Text)
    business_email: Mapped[str | None] = mapped_column(String(320))
    contact_page: Mapped[str | None] = mapped_column(String(2048))
    vdp_url: Mapped[str | None] = mapped_column(String(2048))
    linkedin_url: Mapped[str | None] = mapped_column(String(500))
    country: Mapped[str | None] = mapped_column(String(80), index=True)
    address: Mapped[str | None] = mapped_column(Text)
    security_txt: Mapped[dict] = mapped_column(JSONB, default=dict)
    field_confidence: Mapped[dict] = mapped_column(JSONB, default=dict)  # field -> 0..1
    sources: Mapped[dict] = mapped_column(JSONB, default=dict)  # field -> URL it came from
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityContact(IdTimestampMixin, Base):
    __tablename__ = "security_contacts"

    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    contact_type: Mapped[str] = mapped_column(String(40))  # security_txt_email|security_txt_url|vdp|role_email|contact_page
    value: Mapped[str] = mapped_column(String(1000))
    source_url: Mapped[str | None] = mapped_column(String(2048))
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    preferred: Mapped[bool] = mapped_column(Boolean, default=False)


class Report(IdTimestampMixin, Base):
    __tablename__ = "reports"

    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(20), default="draft")  # draft | final
    files: Mapped[dict] = mapped_column(JSONB, default=dict)  # format -> path
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    highest_severity: Mapped[str | None] = mapped_column(String(20))
    include_informational: Mapped[bool] = mapped_column(Boolean, default=True)
    generated_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    researcher_name: Mapped[str | None] = mapped_column(String(200))


class PipelineStage(str, enum.Enum):
    newly_discovered = "newly_discovered"
    findings_identified = "findings_identified"
    manual_review = "manual_review"
    report_prepared = "report_prepared"
    disclosure_sent = "disclosure_sent"
    response_received = "response_received"
    assessment_authorized = "assessment_authorized"
    proposal_sent = "proposal_sent"
    remediation_in_progress = "remediation_in_progress"
    closed = "closed"


PIPELINE_ORDER = list(PipelineStage)


class Prospect(IdTimestampMixin, Base):
    __tablename__ = "prospects"

    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), unique=True)
    stage: Mapped[PipelineStage] = mapped_column(Enum(PipelineStage, name="pipeline_stage"), default=PipelineStage.newly_discovered, index=True)
    contact_email: Mapped[str | None] = mapped_column(String(320))
    security_contact: Mapped[str | None] = mapped_column(String(1000))
    report_status: Mapped[str] = mapped_column(String(40), default="none")  # none|draft|final
    outreach_status: Mapped[str] = mapped_column(String(40), default="not_contacted", index=True)
    last_contact_date: Mapped[date | None] = mapped_column(Date)
    follow_up_date: Mapped[date | None] = mapped_column(Date, index=True)
    estimated_value: Mapped[float | None] = mapped_column(Numeric(12, 2))
    notes: Mapped[str | None] = mapped_column(Text)

    organization = relationship("Organization")


class OutreachStatus(str, enum.Enum):
    draft = "draft"
    pending_approval = "pending_approval"
    approved = "approved"
    rejected = "rejected"
    sent = "sent"


class OutreachHistory(IdTimestampMixin, Base):
    __tablename__ = "outreach_history"

    prospect_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("prospects.id", ondelete="CASCADE"), index=True)
    template_type: Mapped[str] = mapped_column(String(60))
    recipient: Mapped[str | None] = mapped_column(String(320))
    subject: Mapped[str] = mapped_column(String(500))
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[OutreachStatus] = mapped_column(Enum(OutreachStatus, name="outreach_status"), default=OutreachStatus.draft, index=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_via: Mapped[str | None] = mapped_column(String(20))  # smtp | manual
    rejection_reason: Mapped[str | None] = mapped_column(Text)


class MonitoringJob(IdTimestampMixin, Base):
    __tablename__ = "monitoring_jobs"

    domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), unique=True)
    frequency: Mapped[str] = mapped_column(String(10))  # daily | weekly | monthly
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(40))
    last_changes: Mapped[list] = mapped_column(JSONB, default=list)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Notification(IdTimestampMixin, Base):
    __tablename__ = "notifications"

    kind: Mapped[str] = mapped_column(String(40))  # new_exposure | change | scan_failed | scope_expiring
    title: Mapped[str] = mapped_column(String(300))
    message: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str | None] = mapped_column(String(500))
    read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)


class AuditLog(IdTimestampMixin, Base):
    __tablename__ = "audit_logs"

    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True)
    user_email: Mapped[str | None] = mapped_column(String(320))
    action: Mapped[str] = mapped_column(String(80), index=True)
    entity_type: Mapped[str | None] = mapped_column(String(60), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(64))


class AppSetting(IdTimestampMixin, Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), unique=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)
