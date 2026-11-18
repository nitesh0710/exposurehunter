"""Outreach templates. Every generated message is a DRAFT that a human must review and approve.

The initial disclosure deliberately contains no pricing, no offer of paid services, no deadlines
tied to payment and no claim of access. Paid proposals are separate templates that are only
offered after the organization has responded."""
from __future__ import annotations

from dataclasses import dataclass

from app.models import SEVERITY_ORDER, SecurityFinding
from app.services.findings import confidence_label

TEMPLATE_TYPES = {
    "initial_disclosure": "Initial responsible disclosure",
    "security_contact_request": "Security contact request",
    "follow_up": "Follow-up",
    "report_cover_letter": "Technical report cover letter",
    "assessment_proposal": "Authorized assessment proposal",
    "remediation_proposal": "Remediation service proposal",
}
PAID_TYPES = {"assessment_proposal", "remediation_proposal"}
# Phrases that must never appear in a disclosure (checked before approval; whole-word, case-insensitive).
FORBIDDEN_IN_DISCLOSURE = [
    r"\binvoice", r"\bpayment", r"\bpay\b", r"\bfees?\b", r"\bpric(?:e|es|ing)\b", r"\bbounty\b", r"\bunless you\b",
    r"\b(?:will|would|going to) (?:publish|disclose publicly|go public)", r"\bmake (?:this|it) public\b",
    r"\bdeadline\b", r"\bhacked\b", r"\bbreach(?:ed)?\b", r"\bwe accessed\b", r"\bi accessed\b",
    r"\b(?:we|i) logged in\b", r"\byour data (?:was|has been)\b", r"\bour services\b", r"\bhire us\b", r"\bquote\b",
]


@dataclass
class Sender:
    name: str
    company: str | None
    email: str | None
    website: str | None


def _signature(s: Sender) -> str:
    lines = [s.name]
    if s.company:
        lines.append(s.company)
    if s.email:
        lines.append(s.email)
    if s.website:
        lines.append(s.website)
    return "\n".join(lines)


def _finding_lines(findings: list[SecurityFinding], domains: dict, limit: int = 5) -> str:
    top = sorted([f for f in findings if f.severity.value != "informational"],
                 key=lambda f: (-SEVERITY_ORDER[f.severity], -f.confidence))[:limit]
    out = []
    for f in top:
        label = {"confirmed_misconfiguration": "observed", "potential_exposure": "possible, needs your verification",
                 "unverified_indicator": "unverified indicator"}.get(f.classification.value, "observation")
        out.append(f"- {f.title} ({f.severity.value}, {label}; confidence {confidence_label(f.confidence).lower()})\n"
                   f"  Where: {f.affected_url or domains.get(f.domain_id, '')}\n"
                   f"  Evidence (redacted): {f.evidence[:220]}")
    return "\n".join(out) if out else "- (no non-informational observations)"


def render(template_type: str, *, org_name: str, domains: dict, findings: list[SecurityFinding], sender: Sender,
           recipient_name: str | None = None, report_available: bool = False) -> tuple[str, str]:
    greeting = f"Hello {recipient_name}," if recipient_name else "Hello,"
    domain_list = ", ".join(sorted(set(domains.values())))
    sig = _signature(sender)
    who = f"{sender.name}{', ' + sender.company if sender.company else ''}"

    if template_type == "initial_disclosure":
        subject = f"Security observation on {domain_list}"
        body = f"""{greeting}

My name is {who}. I am writing to let you know about security observations on {domain_list} that are visible to anyone on the public internet.

These come from passive observation of public pages, scripts and response headers only. I did not log in, test any credentials, bypass any protection, or access any non-public data.

What I observed:
{_finding_lines(findings, domains)}

Items marked "needs your verification" are pattern matches that I could not and did not confirm. They may be false positives, and I did not try any value I found.

Could you point me to the right person or team for security reports, if this is not the right address? {"I can share a technical report with full details and remediation steps with them." if report_available else "I am happy to share full technical details with them."}

Thank you for your time.

{sig}"""
        return subject, body

    if template_type == "security_contact_request":
        return (f"Security contact for {domain_list}?", f"""{greeting}

My name is {who}. I have a security observation about {domain_list} that I would like to report responsibly, but I could not find a security.txt file or a published disclosure policy.

Could you tell me the right email address or process for security reports? I will send the details there.

Thank you,

{sig}""")

    if template_type == "follow_up":
        return (f"Following up: security observation on {domain_list}", f"""{greeting}

I am following up on my earlier message about security observations on {domain_list}. I want to make sure it reached the right team.

If you have a preferred channel for security reports, or would like the technical details, please let me know. If this has already been handled, thank you and no reply is needed.

Best regards,

{sig}""")

    if template_type == "report_cover_letter":
        return (f"Technical report: security observations on {domain_list}", f"""{greeting}

As discussed, attached is the technical report for {domain_list}, prepared by {who}.

It lists each observation with its severity, confidence, redacted evidence, likely business impact and recommended remediation. Please note that automated observations require verification by your team and are not proof of exploitability. No credential found during the review was tested or used.

Summary of the main items:
{_finding_lines(findings, domains, limit=8)}

I am glad to answer questions about any item.

Best regards,

{sig}""")

    if template_type == "assessment_proposal":
        return (f"Proposal: authorized security assessment for {org_name}", f"""{greeting}

Thank you for your reply. As requested, here is an outline of an authorized security assessment for {org_name}. This is entirely optional and separate from the observations already shared, which you are free to act on without engaging us.

Proposed scope (to be confirmed in writing before any testing):
- Authorized vulnerability assessment of {domain_list}
- Security configuration review (web server, TLS, headers, cookies)
- API security assessment of the APIs you designate
- A report with prioritized findings and remediation guidance
- Retesting after remediation

Before starting we would agree in writing on the systems in scope, testing windows, contacts, and methods, and nothing outside that agreement would be tested.

[Add timeline, deliverables and commercial terms here.]

Best regards,

{sig}""")

    if template_type == "remediation_proposal":
        return (f"Proposal: remediation support for {org_name}", f"""{greeting}

Following our conversation, here is an outline of optional remediation support for {org_name}:

- Secure configuration remediation (security headers, TLS, cookies, redirects)
- Credential rotation guidance and removal of secrets from public code
- Developer security consultation on build and deployment practices
- Retesting after changes, with a short confirmation report

All work would be done under a written agreement with an agreed scope.

[Add timeline, deliverables and commercial terms here.]

Best regards,

{sig}""")

    raise ValueError(f"unknown template type {template_type}")


def disclosure_violations(template_type: str, body: str) -> list[str]:
    """Words that make a disclosure look coercive or like a sales pitch. Blocks approval."""
    if template_type in PAID_TYPES:
        return []
    import re

    hits = []
    for pat in FORBIDDEN_IN_DISCLOSURE:
        m = re.search(pat, body, re.I)
        if m:
            hits.append(m.group(0))
    return hits
