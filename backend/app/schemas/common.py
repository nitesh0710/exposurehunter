import uuid
from datetime import date, datetime
from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")
EMAIL_RX = r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$"


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


# ---- users / auth ----
class LoginIn(BaseModel):
    email: str = Field(pattern=EMAIL_RX, max_length=320)
    password: str = Field(min_length=1, max_length=200)


class UserOut(ORM):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class UserCreate(BaseModel):
    email: str = Field(pattern=EMAIL_RX, max_length=320)
    full_name: str = Field(default="", max_length=200)
    password: str = Field(min_length=12, max_length=200)
    role: str = Field(pattern="^(admin|analyst|viewer)$")


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, max_length=200)
    role: str | None = Field(default=None, pattern="^(admin|analyst|viewer)$")
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=200)


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=200)


# ---- organizations / scope ----
class OrganizationIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    website: str | None = Field(default=None, max_length=500)
    industry: str | None = Field(default=None, max_length=120)
    country: str | None = Field(default=None, max_length=80)
    notes: str | None = Field(default=None, max_length=10000)


class OrganizationOut(ORM):
    id: uuid.UUID
    name: str
    website: str | None
    industry: str | None
    country: str | None
    notes: str | None
    created_at: datetime


class DomainIn(BaseModel):
    organization_id: uuid.UUID
    domain: str = Field(min_length=3, max_length=253)
    include_subdomains: bool = False
    authorization_status: str = Field(default="pending", pattern="^(pending|authorized|expired|revoked)$")
    authorization_basis: str = Field(pattern="^(owner_written_authorization|vdp_or_bug_bounty|own_asset)$")
    authorized_by: str | None = Field(default=None, max_length=300)
    authorization_reference: str | None = Field(default=None, max_length=1000)
    authorization_date: date | None = None
    expiration_date: date | None = None
    permitted_methods: list[str] = Field(default_factory=lambda: ["passive_http"])
    max_requests_per_minute: int = Field(default=30, ge=1, le=120)
    verification_notes: str | None = Field(default=None, max_length=10000)


class DomainUpdate(BaseModel):
    include_subdomains: bool | None = None
    authorization_status: str | None = Field(default=None, pattern="^(pending|authorized|expired|revoked)$")
    authorization_basis: str | None = Field(default=None, pattern="^(owner_written_authorization|vdp_or_bug_bounty|own_asset)$")
    authorized_by: str | None = Field(default=None, max_length=300)
    authorization_reference: str | None = Field(default=None, max_length=1000)
    authorization_date: date | None = None
    expiration_date: date | None = None
    permitted_methods: list[str] | None = None
    max_requests_per_minute: int | None = Field(default=None, ge=1, le=120)
    verification_notes: str | None = Field(default=None, max_length=10000)


class DomainOut(ORM):
    id: uuid.UUID
    organization_id: uuid.UUID
    domain: str
    include_subdomains: bool
    authorization_status: str
    authorization_basis: str
    authorized_by: str | None
    authorization_reference: str | None
    authorization_date: date | None
    expiration_date: date | None
    permitted_methods: list[str]
    max_requests_per_minute: int
    verification_notes: str | None
    profile: dict
    last_scanned_at: datetime | None
    created_at: datetime
    organization_name: str | None = None
    scope_valid: bool | None = None
    scope_problems: list[str] = []
