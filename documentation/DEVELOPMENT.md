# Development

## Layout

- `backend/app/core`: config (env vars), DB session, security (argon2, tokens), crypto (Fernet, HMAC, redaction), RBAC/CSRF dependencies, rate limiting.
- `backend/app/models`: SQLAlchemy 2.0 models (UUID primary keys, `created_at`/`updated_at`, `last_scanned_at` where relevant).
- `backend/app/scanners`: `scope.py` (normalization and authorization checks), `safe_http.py` (SSRF-safe client), `passive/` (discovery, tech, DNS), `headers/`, `tls/`, `javascript/` (browser), `api_discovery/`, `secrets/`.
- `backend/app/services`: `scan_service.py` orchestrates an assessment and persists results; `monitoring.py`; `findings.py` (severity policy); `audit.py`.
- `backend/app/reports`: report generator (ReportLab PDF, Jinja2 HTML, JSON, CSV) and template.
- `backend/app/intelligence`: company profile extraction.
- `backend/app/crm`: outreach templates and the disclosure wording check.
- `backend/app/api`: FastAPI routers.
- `backend/app/workers`: Celery app and tasks.
- `frontend/app`: Next.js App Router pages; `frontend/components`: UI primitives (shadcn/ui style) and shared components; `frontend/lib`: API client, hooks, auth context.

## Local services

```bash
docker run -d --name eh-pg -e POSTGRES_USER=exposurehunter -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=exposurehunter -p 127.0.0.1:5432:5432 postgres:16-alpine
docker run -d --name eh-redis -p 127.0.0.1:6379:6379 redis:7-alpine
docker exec eh-pg psql -U exposurehunter -c "create database exposurehunter_test"
```

`backend/.env` for development:

```
ENVIRONMENT=development
DATABASE_URL=postgresql+psycopg://exposurehunter:dev@127.0.0.1:5432/exposurehunter
REDIS_URL=redis://127.0.0.1:6379/0
SECRET_KEY=<48 random chars>
ENCRYPTION_KEY=<python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())">
COOKIE_SECURE=false
BOOTSTRAP_ADMIN_EMAIL=admin@exposurehunter.local
BOOTSTRAP_ADMIN_PASSWORD=<12+ chars, mixed>
REPORTS_DIR=./data/reports
SCREENSHOTS_DIR=./data/screenshots
SCANNER_PRIVATE_ALLOWLIST=shop.synthetic.test,secure.synthetic.test   # only to scan the local test sites
```

Synthetic sites for manual testing: `docker build -t eh-testsites testsites && docker run -d -p 127.0.0.1:80:80 -p 127.0.0.1:443:443 eh-testsites`
and add `127.0.0.1 shop.synthetic.test secure.synthetic.test` to your hosts file
(`C:\Windows\System32\drivers\etc\hosts` on Windows).

## Migrations

```bash
alembic revision --autogenerate -m "describe change"
alembic upgrade head
```

Generated migrations import `app.core.crypto` for the encrypted column types (added by the template).

## Tests

`python -m pytest -q` from `backend/` with `TEST_DATABASE_URL` set (the suite drops and recreates the
schema in that database). The synthetic servers bind 127.0.0.2/127.0.0.3 ports 80/443; on Windows/macOS
run the tests inside the backend container:

```bash
docker compose run --rm -e TEST_DATABASE_URL=postgresql+psycopg://exposurehunter:<pw>@postgres:5432/exposurehunter_test -u root backend \
  sh -c "pip install -q -r requirements-dev.txt && python -m pytest -q"
```

(create the `exposurehunter_test` database first).
