# ExposureHunter

Self-hosted **website security exposure intelligence** for authorized assessments. ExposureHunter
passively observes the public surface of domains you are authorized to assess, finds publicly
exposed API references, accidentally published credentials and security misconfigurations, and helps
you report them responsibly.

> **Authorized use only.** Every scan, even a passive one, requires a recorded authorization scope
> (who authorized it, a reference, a validity window and the permitted methods). The scanner only
> sends GET/HEAD requests to in-scope hosts, never contacts private or cloud-metadata addresses,
> never follows redirects out of scope, and never validates, uses or stores discovered credentials.
> See [documentation/SECURITY.md](documentation/SECURITY.md).

## What it does

| Module | Purpose |
| --- | --- |
| Dashboard | Totals, severity/category charts, scan and exposure trends, outreach pipeline, remediation status, recent activity |
| Website Discovery | Authorization scope (single URL, multiple URLs, CSV/asset inventory import), per-method checks, website profile (title, description, technologies, server, HTTPS, TLS, DNS, subdomain references, contacts, security.txt, privacy/terms) |
| Asset Intelligence | Every retrieved public resource, with content hashes and ETags |
| API Exposure | REST, GraphQL, auth, API-doc, dev/staging and internal-host references in public HTML/JS, classified by evidence and confidence |
| Secret Exposure | Pattern + entropy detection of potential credentials. Only redacted evidence and keyed fingerprints are stored; metadata is encrypted at rest; secure deletion |
| Security Analysis | Headers (CSP, HSTS, XCTO, Referrer-Policy, Permissions-Policy, framing), cookies, HTTP→HTTPS, TLS certificate and legacy protocols, directory listings, debug output, source maps, robots/sitemap/security.txt |
| Company Intelligence | Organization profile from the company's own site and security.txt, with per-field confidence; role mailboxes only |
| Vulnerability Management | Triage with filters (severity, confidence, category, classification, status, industry, country, dates), bulk status, notes |
| Report Generator | PDF, HTML, JSON and CSV with the 15 required sections, ExposureHunter branding and the human-verification disclaimer |
| Prospect Management | Built-in CRM with the 10-stage pipeline and gates against skipping manual review |
| Outreach | Disclosure, follow-up, cover letter and (separately) service-proposal templates; human approval, coercive-wording check, one message at a time |
| Monitoring | Daily/weekly/monthly passive re-scans with ETag/Last-Modified reuse, change detection and notifications |
| Settings | Users and roles, detection rules (with a tester), system configuration |
| Audit Logs | Every security-relevant action |

## Quick start (Docker)

Requirements: Docker with Compose v2 (Linux server, or Docker Desktop with WSL2 on Windows/macOS).

```bash
git clone <your copy> exposurehunter && cd exposurehunter
bash scripts/generate-secrets.sh        # writes .env with random secrets and prints the first admin login
docker compose up -d --build
```

Open <http://localhost:8080> and sign in with the admin printed by the script. For anything other than
localhost, put TLS in front (see [documentation/DEPLOYMENT.md](documentation/DEPLOYMENT.md)) and keep
`COOKIE_SECURE=true`. When testing over plain HTTP on localhost, set `COOKIE_SECURE=false` in `.env`.

### Try it on the synthetic test sites

```bash
# in .env: ENVIRONMENT=development and COOKIE_SECURE=false
docker compose -f docker-compose.yml -f docker-compose.testsites.yml up -d --build
```

Then in the UI: **Website Discovery → Add domains**, add `shop.synthetic.test` and `secure.synthetic.test`
as *Our own asset*, status *Authorized*, with a reference, and run an assessment. All "credentials" on
these sites are synthetic random strings.

## Development

Backend (Python 3.12+), from `backend/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt -r requirements-browser.txt
cp ../.env.example .env   # then set DATABASE_URL, REDIS_URL, SECRET_KEY, ENCRYPTION_KEY, COOKIE_SECURE=false
alembic upgrade head
uvicorn app.main:app --reload --port 8000
celery -A app.workers.celery_app worker --loglevel=INFO      # second terminal
celery -A app.workers.celery_app beat --loglevel=INFO        # optional, for monitoring
```

Frontend (Node 22), from `frontend/`:

```bash
npm ci
BACKEND_URL=http://127.0.0.1:8000 npm run dev     # http://localhost:3000, proxies /api to the backend
```

On Windows, use PowerShell equivalents (`$env:BACKEND_URL="http://127.0.0.1:8000"; npm run dev`) or
run everything with Docker Desktop. See [documentation/DEVELOPMENT.md](documentation/DEVELOPMENT.md).

### Tests

```bash
cd backend && TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/exposurehunter_test python -m pytest -q
```

The suite (77 tests) covers authentication, RBAC, CSRF, scope enforcement, SSRF and DNS-rebinding
protection, redirect restrictions, secret redaction and fingerprinting, API discovery, header/cookie/TLS
checks, reports, CRM gates, outreach approval, monitoring, rate limiting and secure deletion. It runs
full scans against local synthetic websites and verifies that no raw synthetic secret ever reaches the
database, reports or any outgoing request. It needs to bind loopback ports 80/443 on 127.0.0.2/127.0.0.3
(run as root or inside the backend container).

## Documentation

- [User guide](documentation/USER_GUIDE.md)
- [Security](documentation/SECURITY.md)
- [Deployment](documentation/DEPLOYMENT.md)
- [Severity and classification](documentation/SEVERITY.md)
- [Development](documentation/DEVELOPMENT.md)
- [Development progress](DEVELOPMENT_PROGRESS.md)

## Project structure

```
backend/app/        api/ core/ models/ schemas/ services/ scanners/{passive,headers,tls,javascript,api_discovery,secrets}/
                    reports/ intelligence/ crm/ workers/
backend/migrations/ Alembic
backend/tests/      pytest suite + synthetic sites
frontend/           Next.js app (app/, components/, lib/)
docker/             Dockerfiles and nginx config
testsites/          Synthetic websites for local demos
documentation/      Guides
scripts/            Helper scripts
```
