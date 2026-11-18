# Security

## Rules of engagement built into the code

| Rule | Where it is enforced |
| --- | --- |
| Only authorized domains are processed | `scanners/scope.py:scope_problems` is checked when an assessment is created **and again when it runs**; revoked or expired scopes are blocked at run time. Monitoring re-checks before every run. |
| Authorization must be documented | A domain can only be marked *authorized* with an authorizing person, a reference, an authorization date and an expiration date. |
| Active-ish methods need stronger authorization | `browser_inspection` requires written owner authorization or an own asset; it is never allowed under a VDP/bug-bounty basis. |
| Passive by default | The scanner performs GET and HEAD only (`SafeFetcher.fetch` refuses other methods). No payloads, fuzzing, wordlists, login attempts, form submission or parameter tampering. The only fixed paths requested are `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/security.txt` and six well-known API documentation paths. |
| No third-party crawling | Links to hosts outside the scope are recorded but never requested. Subdomains are only fetched when "include subdomains" is set. |
| No credential use | Discovered values are never sent anywhere. The fetcher has a header allowlist (`user-agent`, `accept`, `accept-language`, `if-none-match`, `if-modified-since`); anything else, including `Authorization` and `Cookie`, is refused. Cookies are cleared before every request. Tests assert that no synthetic secret appears in any request. |
| No exploitation | No directory traversal, injection, authentication bypass, command execution, file extraction, `.git`/`.env` probing, or denial-of-service. |
| No arbitrary IP ranges | Domains are names, not IPs; literal IPs, wildcards and URLs with credentials are rejected at input. |
| Human approval for outreach | Every message is a draft until approved by a signed-in analyst who confirms they reviewed it; disclosures are checked for payment, deadline, publication-threat and access-claim wording; proposals can only be drafted after the organization responds; one recipient per message, 10 messages/hour/user, no bulk sending. |

## SSRF protections

`backend/app/scanners/safe_http.py`:

- Scheme must be `http`/`https`; port must be in `SCANNER_ALLOWED_PORTS` (default 80, 443).
- The host must be inside the assessment's `ScopeGuard`.
- DNS is resolved inside the connection backend (`SafeNetworkBackend.connect_tcp`). **Every** address
  returned must be public: loopback, RFC 1918, CGNAT (100.64/10), link-local, multicast, reserved,
  unspecified, IPv4-mapped/6to4 forms of those, and cloud metadata addresses (169.254.169.254,
  169.254.170.2, 100.100.100.200, fd00:ec2::254) are refused.
- The socket connects to the IP that was just validated, so a second DNS answer cannot redirect the
  connection (DNS rebinding). TLS SNI and certificate checks still use the hostname.
- Redirects are followed manually (max 5); every hop is re-checked against scope, scheme and port.
  Out-of-scope redirects are recorded and not followed.
- No proxy from the environment is used (`trust_env=False`): a proxy would hide the real destination.
- Response bodies are capped (`SCANNER_MAX_RESPONSE_BYTES`, default 3 MB); connect and read timeouts apply.
- Requests are paced per domain (`max_requests_per_minute` per scope entry, shared across workers via Redis).

Browser inspection (Playwright) intercepts every request and aborts those to out-of-scope hosts or
hosts resolving to non-public addresses. Chromium resolves DNS itself after that check, so rebinding
protection there is check-then-use; this is why the method requires written owner authorization and
is off by default.

`SCANNER_PRIVATE_ALLOWLIST` exists only so the synthetic test sites can be scanned in development.
The application refuses to start with a non-empty allowlist when `ENVIRONMENT=production`.

## Handling of potential secrets

- Raw values exist only inside `scanners/secrets/detector.py:scan_text` while a match is evaluated.
- Stored: category, rule, source URL, file name, line, confidence, severity, a **keyed HMAC-SHA256
  fingerprint** (keyed by `SECRET_KEY`, so it cannot be brute-forced offline without the key), and
  redacted evidence (at most a quarter of the characters, never more than 4).
- The surrounding context is stored with every matched value redacted and any other long
  high-entropy token masked.
- Redacted evidence and metadata are **Fernet-encrypted at rest** (`ENCRYPTION_KEY`).
- Secure deletion (admin): encrypted fields are overwritten, linked finding evidence is purged, then the
  row is deleted and the action audited. PostgreSQL keeps old row versions until vacuum; run
  `VACUUM` on `potential_secrets` if you need them physically gone, and rotate `ENCRYPTION_KEY` to make
  old backups unreadable.
- No secret value is ever sent to a third-party AI service or any other external service.
- Tests (`tests/test_end_to_end.py`) dump every table and every report format after a full scan and
  assert none of the synthetic secret values appear.

## Application security

- **Authentication:** argon2id password hashing, minimum 12 characters with 3 character classes,
  equal-time responses for unknown users, lockout after 5 failures (15 minutes), login rate limit per
  IP and per email.
- **Sessions:** random 256-bit tokens in an HttpOnly, SameSite=Lax, Secure cookie; only the SHA-256 of
  the token is stored; 12-hour lifetime; logout and password changes revoke sessions.
- **CSRF:** double-submit token: unsafe methods must send `X-CSRF-Token` matching the session's token.
- **RBAC:** admin (users, rules, purge, audit), analyst (scope, scans, triage, reports, CRM, outreach),
  viewer (read-only).
- **Input validation:** Pydantic schemas with length and pattern limits; SQLAlchemy parameterized
  queries; custom detection rules reject nested quantifiers (ReDoS); CSV import limited to 2 MB.
- **Output safety:** reports escape HTML; CSV export neutralizes formula injection; report downloads
  are restricted to the reports directory.
- **Rate limiting:** per-IP API limit in the app plus nginx `limit_req` zones for `/api` and login.
- **Headers:** strict CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy at nginx;
  the API adds its own restrictive headers and `Cache-Control: no-store`.
- **Audit logging:** logins, failures, lockouts, scope changes, assessments (including rejected scope
  checks), triage, reports and downloads, rule changes, outreach decisions and sends, purges.
- **Secrets management:** all secrets come from environment variables; `.env` is created with mode 600.
- **Container isolation:** PostgreSQL and Redis sit on an internal network with no internet access and
  are not reachable from nginx; only the worker (the scanner) is on the egress network; containers run
  as non-root users; Redis requires a password.

## Reporting a vulnerability in ExposureHunter

Report security issues in this application to the maintainers privately rather than in a public issue.
