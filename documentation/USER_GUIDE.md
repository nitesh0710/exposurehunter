# User guide

## Roles

- **Admin:** everything, plus users, detection rules, secure deletion and audit logs.
- **Analyst:** manage scope, run assessments, triage findings, generate reports, manage prospects, draft/approve/send outreach.
- **Viewer:** read-only.

## 1. Record the authorization scope (Website Discovery)

1. **Add domains** → choose *Single URL*, *Multiple URLs*, or *CSV / asset inventory*.
2. Pick or create the organization.
3. Record the authorization:
   - **Basis:** written authorization from the owner, a published VDP/bug-bounty program that covers the domain, or your own asset.
   - **Authorized by** and **reference** (contract number, program URL, ticket).
   - **Authorization date** and **expiration date**.
   - **Permitted methods:** passive HTTP (always), DNS lookup, TLS inspection, scheduled monitoring, browser inspection (owner authorization only).
   - Optional: include subdomains, per-domain request rate, verification notes.
4. Set status to **Authorized** only when you hold that authorization. Pending, expired and revoked domains cannot be scanned.

CSV columns: `organization, domain, authorization_basis, authorized_by, authorization_reference,
authorization_date, expiration_date, permitted_methods, status, include_subdomains`
(`permitted_methods` separated by semicolons; dates as `YYYY-MM-DD`).

## 2. Run an assessment

Select domains of one organization → **Run assessment**, or open a domain → **Run assessment**. Choose
methods (limited to what every selected domain permits). The assessment page shows live progress, the
scope snapshot it ran under, and a log.

The domain page then shows the public profile: title, description, technologies, server, HTTPS and
redirect behavior, TLS certificate, DNS records, policies, role contacts and subdomain references.

## 3. Review results

- **API Exposure:** API references with type, classification and confidence. References to hosts outside scope are never contacted.
- **Secret Exposure:** potential credentials, redacted. Open one to see the redacted context and remediation. Mark *False positive*, *Remediated*, or *Confirmed by organization*. Never copy or test values from the public file. Admins can **securely delete** a record.
- **Security Analysis:** a pass/fail matrix of configuration checks per domain, plus the related findings.
- **Vulnerability Management:** all findings with filters. Select rows for bulk status changes; open a finding to change status/severity and add reviewer notes.
- **Company Intelligence:** profile fields with confidence and source. Analysts can correct fields (marked "manually verified").

## 4. Report

**Reports → New report:** organization, optional assessment, title, "prepared by", formats (PDF,
HTML, JSON, CSV) and whether to include informational items. False positives and remediated items are
excluded. Mark a report *Final* when reviewed.

## 5. Prospects and outreach

The prospect pipeline has ten stages, from *Newly discovered* to *Closed*. Assessments create
prospects automatically. The pipeline has two gates:

- You cannot move past *Manual review* until at least one finding has been reviewed (confirmed, in review, or accepted risk).
- *Disclosure sent* is set only by sending an approved disclosure from Outreach.

**Outreach:**

1. **New draft:** pick the prospect and template, and fill in your name and company and the recipient (preferably the security contact from security.txt).
2. Edit the draft, then **Submit for approval**.
3. An analyst or admin opens it, ticks the review confirmation and clicks **Approve**. Approval is blocked if a disclosure mentions payment, fees, deadlines, publication threats or claims of access.
4. Click **I sent it myself** (after sending it from your own mail client), or **Send via SMTP** if SMTP is configured.

Service proposals (*Authorized assessment proposal*, *Remediation service proposal*) are separate
templates. They can only be drafted after the organization has responded.

## 6. Monitoring

On a domain whose scope permits monitoring, click **Monitor** (or use **Monitoring → Add**), and
choose daily, weekly or monthly. Each run:
- compares security headers, the TLS certificate, referenced API URLs and public scripts with the previous run;
- skips unchanged scripts using ETag/Last-Modified;
- sends a notification (bell icon) for new exposures and changes.

Runs are skipped automatically when the authorization expires. You'll get notified seven days before expiry, and again when it expires.

## 7. Search and filters

The top search bar finds domains, companies, contact emails, API endpoints, findings, technologies,
severities (type `high`) and pipeline stages. List pages have their own filters, sorting and pagination.

## 8. Settings and audit

- **Settings → Account:** change your password. This signs out your other sessions.
- **Users** (admin): add users, change roles, deactivate.
- **Detection rules:** enable or disable built-in rules, add custom rules, and test rules against synthetic text.
- **System:** read-only scanner and SMTP configuration.
- **Audit Logs** (admin): every security-relevant action, filterable by action, user and date.
