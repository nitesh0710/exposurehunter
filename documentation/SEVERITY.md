# Severity, confidence and classification

## Severity levels

| Level | Meaning | Typical examples |
| --- | --- | --- |
| Critical | Evidence of a severe exposure requiring immediate professional review | A private key block, a cloud secret key with context, a database URL with a password, a live-format Stripe secret key, all at confidence ≥ 0.8 |
| High | Potentially serious exposure with meaningful security implications | AWS access key ID, GitHub/Slack/SendGrid tokens, expired or invalid TLS certificate, site not available over HTTPS |
| Medium | Weakness that should be addressed | Missing CSP or HSTS, session cookie without Secure/HttpOnly, no HTTP→HTTPS redirect, directory listing, debug output, deprecated TLS versions accepted, JWTs in public code |
| Low | Minor configuration issue | Missing X-Content-Type-Options, Referrer-Policy, Permissions-Policy, clickjacking protection; public source maps; public API docs; no security.txt; missing SPF/DMARC; references to internal or non-production hosts |
| Informational | Publicly observable information without demonstrated impact | robots.txt, sitemap.xml, published security.txt, version banners, publishable keys (Stripe `pk_live_`) |

## Rules applied to every finding (`services/findings.py:normalize`)

1. API references, header and cookie issues can **never** be critical.
2. Critical requires confidence ≥ 0.8; otherwise it is reported as high.
3. Confidence below 0.5 lowers severity by one level, and a potential exposure becomes an unverified indicator.
4. Informational observations always have informational severity.
5. Analysts can override severity on review (except to make an API reference critical); the change is audited.

## Classification

| Classification | Meaning |
| --- | --- |
| Confirmed misconfiguration | Observed directly in a public response (for example, a missing header) |
| Potential exposure | Strong evidence of a possible exposure that only the owner can verify (for example, a string matching a credential format) |
| Unverified indicator | Weaker evidence or an indirect signal (for example, an internal hostname in public code) |
| Informational observation | Normal public information |

## Confidence

Each finding has a confidence between 0 and 1, shown as High (≥ 0.75), Medium (≥ 0.5) or Low. For
secrets it starts from the rule's base confidence and is adjusted for entropy, test-file paths and
key types that are public by design. Placeholders (`your_api_key_here`, `${…}`, `changeme`…) and
low-entropy values are ignored.

An endpoint appearing in JavaScript is not a vulnerability: plain API references are informational.
