import enum
import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.crypto import EncryptedJSON, EncryptedText
from app.models.base import Base, IdTimestampMixin, utcnow


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


SEVERITY_ORDER = {s: i for i, s in enumerate([Severity.informational, Severity.low, Severity.medium, Severity.high, Severity.critical])}


class Classification(str, enum.Enum):
    confirmed_misconfiguration = "confirmed_misconfiguration"
    potential_exposure = "potential_exposure"
    unverified_indicator = "unverified_indicator"
    informational = "informational"


class FindingStatus(str, enum.Enum):
    open = "open"
    in_review = "in_review"
    confirmed = "confirmed"
    false_positive = "false_positive"
    remediated = "remediated"
    accepted_risk = "accepted_risk"


class SecretStatus(str, enum.Enum):
    requires_manual_verification = "requires_manual_verification"
    confirmed_exposure = "confirmed_exposure"
    false_positive = "false_positive"
    remediated = "remediated"


class DiscoveredAsset(IdTimestampMixin, Base):
    __tablename__ = "discovered_assets"
    __table_args__ = (UniqueConstraint("domain_id", "url"),)

    domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"))
    url: Mapped[str] = mapped_column(String(2048))
    asset_type: Mapped[str] = mapped_column(String(40), index=True)  # page|script|robots|sitemap|security_txt|source_map|api_doc|subdomain_ref
    status_code: Mapped[int | None] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(200))
    content_length: Mapped[int | None] = mapped_column(BigInteger)
    content_hash: Mapped[str | None] = mapped_column(String(64))
    etag: Mapped[str | None] = mapped_column(String(300))
    last_modified: Mapped[str | None] = mapped_column(String(100))
    title: Mapped[str | None] = mapped_column(String(500))
    technologies: Mapped[list] = mapped_column(JSONB, default=list)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class APIEndpoint(IdTimestampMixin, Base):
    __tablename__ = "api_endpoints"
    __table_args__ = (UniqueConstraint("domain_id", "fingerprint"),)

    domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"))
    value: Mapped[str] = mapped_column(String(2048), index=True)  # path or URL as referenced
    endpoint_type: Mapped[str] = mapped_column(String(40), index=True)
    host: Mapped[str | None] = mapped_column(String(253))
    in_scope_host: Mapped[bool] = mapped_column(Boolean, default=True)
    source_url: Mapped[str] = mapped_column(String(2048))
    line_number: Mapped[int | None] = mapped_column(Integer)
    context: Mapped[str | None] = mapped_column(Text)  # surrounding code, secrets redacted
    classification: Mapped[Classification] = mapped_column(Enum(Classification, name="classification"), default=Classification.informational)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    fingerprint: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecretRule(IdTimestampMixin, Base):
    """Configurable detection rule. Built-in rules are seeded and may be disabled but not deleted."""

    __tablename__ = "secret_rules"

    rule_id: Mapped[str] = mapped_column(String(80), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(60))
    pattern: Mapped[str] = mapped_column(Text)
    secret_group: Mapped[int] = mapped_column(Integer, default=0)  # regex group holding the secret
    min_entropy: Mapped[float] = mapped_column(Float, default=0.0)
    base_confidence: Mapped[float] = mapped_column(Float, default=0.6)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), default=Severity.medium)
    publishable: Mapped[bool] = mapped_column(Boolean, default=False)  # keys designed to be public (e.g. Stripe pk_)
    remediation: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)


class PotentialSecret(IdTimestampMixin, Base):
    """A pattern match that MAY be a secret. The value itself is never stored."""

    __tablename__ = "potential_secrets"
    __table_args__ = (UniqueConstraint("domain_id", "rule_id", "fingerprint"),)

    domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"))
    category: Mapped[str] = mapped_column(String(60), index=True)
    rule_id: Mapped[str] = mapped_column(String(80))
    source_url: Mapped[str] = mapped_column(String(2048))
    file_name: Mapped[str | None] = mapped_column(String(300))
    line_number: Mapped[int | None] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"))
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)  # HMAC of the value
    redacted_evidence: Mapped[str] = mapped_column(EncryptedText)  # e.g. AKIA****************
    encrypted_metadata: Mapped[dict] = mapped_column(EncryptedJSON, default=dict)  # redacted context, entropy, length
    status: Mapped[SecretStatus] = mapped_column(
        Enum(SecretStatus, name="secret_status"), default=SecretStatus.requires_manual_verification, index=True
    )
    remediation: Mapped[str] = mapped_column(Text, default="")
    locations: Mapped[list] = mapped_column(JSONB, default=list)  # other URLs where the same value appears
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityFinding(IdTimestampMixin, Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        UniqueConstraint("domain_id", "fingerprint"),
        Index("ix_findings_sev_status", "severity", "status"),
    )

    domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("authorized_domains.id", ondelete="CASCADE"), index=True)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("assessments.id", ondelete="SET NULL"))
    category: Mapped[str] = mapped_column(String(40), index=True)  # headers|cookies|transport|tls|exposure|api|secret|information
    check_id: Mapped[str] = mapped_column(String(80), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text, default="")  # always redacted
    affected_url: Mapped[str | None] = mapped_column(String(2048))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    classification: Mapped[Classification] = mapped_column(Enum(Classification, name="classification"), index=True)
    business_impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list] = mapped_column(JSONB, default=list)
    status: Mapped[FindingStatus] = mapped_column(Enum(FindingStatus, name="finding_status"), default=FindingStatus.open, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    related_secret_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("potential_secrets.id", ondelete="SET NULL"))
    related_endpoint_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("api_endpoints.id", ondelete="SET NULL"))
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    reviewer_notes: Mapped[str | None] = mapped_column(Text)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
