# Development progress

## Phase 1 — Foundation ✅
- FastAPI backend, SQLAlchemy 2.0 models for all 16 required tables (plus sessions, notifications,
  secret rules, settings), UUID keys, `created_at`/`updated_at`/`last_scanned_at`, indexes.
- Alembic migration `0001_initial_schema`.
- Authentication: argon2id, server-side sessions (hashed tokens, HttpOnly cookie), CSRF double-submit,
  RBAC (admin/analyst/viewer), lockout, login and API rate limits, audit logging.
- Docker: backend, worker (Playwright), beat, frontend, nginx, PostgreSQL, Redis; internal data network,
  egress only for the worker; non-root containers.

## Phase 2 — Dashboard, scope, discovery ✅
- Authorization scope with basis, authorizer, reference, validity window and permitted methods; single,
  multiple and CSV/asset-inventory input; per-method checks; re-checked at run time.
- Website discovery: HTTP/HTTPS homepage, redirect behavior, robots.txt, sitemap, security.txt, in-scope
  crawl, technologies, server, policies, role contacts, subdomain references, DNS, TLS metadata.
- Dashboard with 10 cards, 6 charts and recent activity.

## Phase 3 — Detection engines ✅
- SSRF-safe client: DNS validated at connect time (rebinding-safe), private/metadata blocking, scoped
  redirects, size limits, timeouts, per-domain pacing, no proxies, header allowlist.
- API reference extraction (REST, GraphQL, auth, docs, dev/staging, internal hosts) with confidence.
- Secret detection: 24 configurable rules, entropy, placeholder filtering, redaction, keyed fingerprints,
  encrypted metadata, de-duplication, secure deletion.
- Header, cookie, transport, directory-listing, debug-output, source-map and informational checks.
- TLS: certificate metadata, validation, expiry, key/signature strength, legacy protocol handshakes.

## Phase 4 — Findings and intelligence ✅
- Severity policy (no critical API references; critical needs confidence ≥ 0.8; low confidence downgrades),
  four classifications, triage statuses, bulk updates, reviewer notes.
- Company profiles from JSON-LD/meta/security.txt with per-field confidence and sources; personal
  addresses excluded.

## Phase 5 — Reports and CRM ✅
- Reports in PDF (ReportLab), HTML, JSON and CSV with all 15 sections, branding and disclaimer.
- CRM with the 10-stage pipeline and gates (manual review before reporting; disclosure stage only via sent outreach).
- Six outreach templates; disclosures checked for coercive wording; proposals only after a response;
  human approval with review confirmation; one message at a time (SMTP optional).

## Phase 6 — Monitoring, notifications, audit, filtering ✅
- Celery beat monitoring (daily/weekly/monthly) with ETag/Last-Modified reuse, change detection for headers,
  certificates, API references and scripts; notifications; authorization expiry handling.
- Audit log UI; global search; filters by date range, industry, country, severity, confidence, category,
  classification, status and outreach status.

## Phase 7 — Testing and hardening ✅
- 77 automated tests, including full scans of local synthetic sites, proving: only in-scope hosts contacted,
  only GET/HEAD, no discovered credential in any request, no raw secret in any table or report.
- UI verified end to end in a headless browser (login, assessment through the worker, all module pages,
  report generation) with no page, console or server errors.
- Full Docker Compose stack (9 services incl. synthetic sites) built from scratch and verified in a
  browser at http://localhost:8080 starting from an empty database: login, scope added through the
  UI, assessment executed by the worker container, every module page, PDF report download, and the
  outreach flow draft → submit → approve (blocked until review confirmed) → sent, which moved the
  prospect to "Disclosure sent". No page, console or 5xx errors.
- Not exercised inside Docker: browser inspection (verified in local development), SMTP sending
  (no SMTP server here), real-internet targets (this build environment has no direct egress).

## Known limitations
- Browser inspection's DNS-rebinding protection is check-then-use (Chromium resolves DNS itself); hence
  it requires written owner authorization and is off by default.
- Company details such as industry and country are inferred heuristically and carry a confidence score.
- Secure deletion cannot erase PostgreSQL row versions until `VACUUM`; see SECURITY.md.
- Legacy TLS 1.0/1.1 support may be reported as "untestable" when the local OpenSSL build cannot offer
  those protocols.
