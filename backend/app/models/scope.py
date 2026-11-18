import enum
import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, IdTimestampMixin


class AuthorizationStatus(str, enum.Enum):
    pending = "pending"
    authorized = "authorized"
    expired = "expired"
    revoked = "revoked"


class AuthorizationBasis(str, enum.Enum):
    owner_written_authorization = "owner_written_authorization"
    vdp_or_bug_bounty = "vdp_or_bug_bounty"  # a published program whose scope covers this domain
    own_asset = "own_asset"  # the user's own organization


class Method(str, enum.Enum):
    passive_http = "passive_http"  # GET public pages, scripts, robots, sitemap, security.txt
    dns_lookup = "dns_lookup"  # public DNS records
    tls_inspection = "tls_inspection"  # TLS handshakes to read certificate and protocol support
    browser_inspection = "browser_inspection"  # headless browser render (needs owner authorization)
    monitoring = "monitoring"  # scheduled repeat scans


class AssessmentStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    blocked = "blocked"  # scope check failed


class Organization(IdTimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(300), index=True)
    website: Mapped[str | None] = mapped_column(String(500))
    industry: Mapped[str | None] = mapped_column(String(120), index=True)
    country: Mapped[str | None] = mapped_column(String(80), index=True)
    notes: Mapped[str | None] = mapped_column(Text)

    domains: Mapped[list["AuthorizedDomain"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class AuthorizedDomain(IdTimestampMixin, Base):
    __tablename__ = "authorized_domains"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    domain: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=False)

    authorization_status: Mapped[AuthorizationStatus] = mapped_column(
        Enum(AuthorizationStatus, name="authorization_status"), default=AuthorizationStatus.pending, index=True
    )
    authorization_basis: Mapped[AuthorizationBasis] = mapped_column(Enum(AuthorizationBasis, name="authorization_basis"))
    authorized_by: Mapped[str | None] = mapped_column(String(300))  # name/role of the person who authorized
    authorization_reference: Mapped[str | None] = mapped_column(String(1000))  # contract id, program URL, ticket
    authorization_date: Mapped[date | None] = mapped_column(Date)
    expiration_date: Mapped[date | None] = mapped_column(Date, index=True)
    permitted_methods: Mapped[list[str]] = mapped_column(ARRAY(String(40)), default=list)
    max_requests_per_minute: Mapped[int] = mapped_column(Integer, default=30)
    verification_notes: Mapped[str | None] = mapped_column(Text)

    # Latest discovery profile (title, description, tech, TLS, DNS, policies...)
    profile: Mapped[dict] = mapped_column(JSONB, default=dict)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    organization: Mapped[Organization] = relationship(back_populates="domains")


class Assessment(IdTimestampMixin, Base):
    __tablename__ = "assessments"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(300))
    status: Mapped[AssessmentStatus] = mapped_column(
        Enum(AssessmentStatus, name="assessment_status"), default=AssessmentStatus.queued, index=True
    )
    trigger: Mapped[str] = mapped_column(String(40), default="manual")  # manual | monitoring
    requested_methods: Mapped[list[str]] = mapped_column(ARRAY(String(40)), default=list)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[dict] = mapped_column(JSONB, default=dict)
    log: Mapped[list] = mapped_column(JSONB, default=list)
    error: Mapped[str | None] = mapped_column(Text)

    scopes: Mapped[list["AssessmentScope"]] = relationship(back_populates="assessment", cascade="all, delete-orphan")
    organization: Mapped[Organization] = relationship()


class AssessmentScope(IdTimestampMixin, Base):
    """Snapshot of what was authorized for each domain at the moment an assessment ran."""

    __tablename__ = "assessment_scopes"
    __table_args__ = (UniqueConstraint("assessment_id", "authorized_domain_id"),)

    assessment_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    authorized_domain_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), index=True
    )
    domain: Mapped[str] = mapped_column(String(253))
    methods: Mapped[list[str]] = mapped_column(ARRAY(String(40)), default=list)
    authorization_basis: Mapped[str] = mapped_column(String(60))
    authorization_reference: Mapped[str | None] = mapped_column(String(1000))
    expiration_date: Mapped[date | None] = mapped_column(Date)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result: Mapped[dict] = mapped_column(JSONB, default=dict)

    assessment: Mapped[Assessment] = relationship(back_populates="scopes")
    authorized_domain: Mapped[AuthorizedDomain] = relationship()
