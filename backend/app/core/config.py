"""Application configuration, loaded from environment variables (see .env.example)."""
from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "ExposureHunter"
    environment: str = "production"  # production | development | test

    database_url: str = "postgresql+psycopg://exposurehunter:exposurehunter@localhost:5432/exposurehunter"
    redis_url: str = "redis://localhost:6379/0"

    # Secrets. SECRET_KEY signs nothing client-side; it seeds the HMAC used for evidence
    # fingerprints. ENCRYPTION_KEY is a Fernet key (32 url-safe base64 bytes) for data at rest.
    secret_key: str = Field(min_length=32)
    encryption_key: str = Field(min_length=40)

    # Sessions
    session_cookie_name: str = "eh_session"
    csrf_cookie_name: str = "eh_csrf"
    session_ttl_hours: int = 12
    cookie_secure: bool = True

    # Login protection
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    login_rate_limit_per_minute: int = 10
    api_rate_limit_per_minute: int = 300

    # First admin (created at startup if no users exist)
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: str | None = None

    # Scanner limits
    scanner_user_agent: str = "ExposureHunter/1.0 (+passive security observation; contact via security.txt)"
    scanner_timeout_seconds: float = 15.0
    scanner_max_response_bytes: int = 3_000_000
    scanner_max_redirects: int = 5
    scanner_max_pages: int = 25
    scanner_max_scripts: int = 40
    scanner_default_requests_per_minute: int = 30
    scanner_allowed_ports: Annotated[list[int], NoDecode] = [80, 443]
    # Extra CA bundle to trust (e.g. a corporate TLS-inspecting proxy). Empty = system/certifi defaults.
    scanner_ca_bundle: str | None = None
    # DEVELOPMENT/TEST ONLY: exact hostnames allowed to resolve to private addresses
    # (for the synthetic test sites). Must stay empty in production.
    scanner_private_allowlist: Annotated[list[str], NoDecode] = []

    reports_dir: str = "/data/reports"
    screenshots_dir: str = "/data/screenshots"

    # Optional SMTP for sending human-approved outreach (one message at a time).
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True

    cors_origins: Annotated[list[str], NoDecode] = []

    @field_validator("scanner_allowed_ports", "scanner_private_allowlist", "cors_origins", mode="before")
    @classmethod
    def _split_csv(cls, v):
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if s.is_production and s.scanner_private_allowlist:
        raise RuntimeError("SCANNER_PRIVATE_ALLOWLIST must be empty when ENVIRONMENT=production")
    return s
