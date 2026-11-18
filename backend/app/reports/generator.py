"""Report generation (HTML, PDF, JSON, CSV). Evidence is already redacted in the database;
reports never include secret values."""
from __future__ import annotations

import csv
import io
import json
import os
import uuid
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import (
    SEVERITY_ORDER, Assessment, AuthorizedDomain, CompanyProfile, FindingStatus, Organization, Report, SecurityContact,
    SecurityFinding, Severity,
)
from app.services.findings import confidence_label

DISCLAIMER = (
    "This report contains automated observations of publicly accessible information collected with passive techniques "
    "within the documented authorization scope. Automated observations require human verification and do not constitute "
    "proof of exploitability. No vulnerability was exploited, no authentication was bypassed, and no discovered credential "
    "was validated, used or stored in full. Potential secrets are shown in redacted form only."
)
METHODOLOGY = [
    "Retrieved public pages, scripts, robots.txt, sitemap.xml and security.txt of in-scope hosts with GET/HEAD requests only, "
    "paced per domain and limited in size.",
    "Analyzed HTTP response headers, cookies and redirect behavior for security configuration.",
    "Inspected the TLS certificate and protocol support using standard handshakes (where permitted).",
    "Looked up public DNS records (where permitted).",
    "Searched public HTML and JavaScript for API references and for patterns resembling credentials, using configurable rules and entropy analysis.",
    "Classified each observation by severity and confidence, and separated confirmed misconfigurations from potential exposures, unverified indicators and informational observations.",
]
LIMITATIONS = [
    "Only publicly reachable content within scope was examined; authenticated areas, internal systems and third-party services were not.",
    "Pattern-based secret detection produces false positives and cannot tell whether a credential is active. Detected strings were never tested.",
    "An API reference in public code is not by itself a vulnerability. Referenced hosts outside scope were not contacted.",
    "Results reflect the state of the website at the time of the assessment.",
    "Absence of a finding does not mean absence of vulnerabilities.",
]
SEV_COLORS = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "informational": "#64748b"}
CLASS_LABEL = {"confirmed_misconfiguration": "Confirmed misconfiguration", "potential_exposure": "Potential exposure",
               "unverified_indicator": "Unverified indicator", "informational": "Informational observation"}

_env = Environment(loader=PackageLoader("app.reports", "templates"), autoescape=select_autoescape(["html"]))


def collect(db: Session, report: Report) -> dict:
    org = db.get(Organization, report.organization_id)
    a = db.get(Assessment, report.assessment_id) if report.assessment_id else None
    domains = list(db.scalars(select(AuthorizedDomain).where(AuthorizedDomain.organization_id == org.id)).all())
    dom_ids = [d.id for d in domains]
    q = select(SecurityFinding).where(SecurityFinding.domain_id.in_(dom_ids),
                                      SecurityFinding.status.notin_([FindingStatus.false_positive, FindingStatus.remediated]))
    if not report.include_informational:
        q = q.where(SecurityFinding.severity != Severity.informational)
    findings = sorted(db.scalars(q).all(), key=lambda f: (-SEVERITY_ORDER[f.severity], -f.confidence, f.title))
    profile = db.scalar(select(CompanyProfile).where(CompanyProfile.organization_id == org.id))
    contacts = list(db.scalars(select(SecurityContact).where(SecurityContact.organization_id == org.id)).all())
    by_sev = {s.value: 0 for s in Severity}
    by_class: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity.value] += 1
        by_class[f.classification.value] = by_class.get(f.classification.value, 0) + 1
    scope = [{"domain": d.domain, "include_subdomains": d.include_subdomains, "basis": d.authorization_basis.value,
              "authorized_by": d.authorized_by, "reference": d.authorization_reference,
              "authorization_date": d.authorization_date.isoformat() if d.authorization_date else None,
              "expiration_date": d.expiration_date.isoformat() if d.expiration_date else None,
              "methods": d.permitted_methods, "status": d.authorization_status.value} for d in domains]
    highest = next((s for s in ["critical", "high", "medium", "low", "informational"] if by_sev[s]), None)
    screenshots = []
    for d in domains:
        shot = ((d.profile or {}).get("browser") or {}).get("screenshot")
        if shot and os.path.exists(shot):
            screenshots.append({"domain": d.domain, "path": shot})
    return {
        "brand": get_settings().app_name,
        "report": report, "org": org, "assessment": a, "profile": profile, "contacts": contacts, "scope": scope,
        "findings": findings, "by_sev": by_sev, "by_class": by_class, "highest": highest,
        "generated_at": datetime.now(timezone.utc), "methodology": METHODOLOGY, "limitations": LIMITATIONS,
        "disclaimer": DISCLAIMER, "sev_colors": SEV_COLORS, "class_label": CLASS_LABEL, "confidence_label": confidence_label,
        "screenshots": screenshots, "domains": {d.id: d.domain for d in domains},
    }


def executive_summary(ctx: dict) -> str:
    n = len(ctx["findings"])
    if n == 0:
        return (f"No security observations requiring action were recorded for {ctx['org'].name} within the assessed scope. "
                "See Limitations for what this assessment does not cover.")
    s = ctx["by_sev"]
    parts = [f"{s[k]} {k}" for k in ["critical", "high", "medium", "low", "informational"] if s[k]]
    confirmed = ctx["by_class"].get("confirmed_misconfiguration", 0)
    potential = ctx["by_class"].get("potential_exposure", 0) + ctx["by_class"].get("unverified_indicator", 0)
    txt = (f"The passive assessment of {ctx['org'].name} recorded {n} observation(s): {', '.join(parts)}. "
           f"{confirmed} are confirmed configuration weaknesses observed directly in public responses; "
           f"{potential} are potential exposures or unverified indicators that need manual verification by the organization. ")
    if s["critical"] or s["high"]:
        txt += ("The highest-priority items should be reviewed promptly by the responsible team, starting with any "
                "potential credential exposure, which should be treated as compromised until verified otherwise. ")
    txt += "Most configuration items can be resolved through web server or application settings."
    return txt


def render_html(ctx: dict) -> str:
    return _env.get_template("report.html").render(**ctx, executive_summary=executive_summary(ctx))


def render_json(ctx: dict) -> str:
    return json.dumps({
        "report": {"id": str(ctx["report"].id), "title": ctx["report"].title, "generated_at": ctx["generated_at"].isoformat(),
                   "tool": ctx["brand"], "disclaimer": DISCLAIMER},
        "organization": {"name": ctx["org"].name, "website": ctx["org"].website, "industry": ctx["org"].industry,
                         "country": ctx["org"].country},
        "assessment": {"id": str(ctx["assessment"].id), "name": ctx["assessment"].name,
                       "started_at": ctx["assessment"].started_at.isoformat() if ctx["assessment"].started_at else None,
                       "completed_at": ctx["assessment"].completed_at.isoformat() if ctx["assessment"].completed_at else None}
        if ctx["assessment"] else None,
        "scope": ctx["scope"], "methodology": METHODOLOGY, "limitations": LIMITATIONS,
        "summary": {"by_severity": ctx["by_sev"], "by_classification": ctx["by_class"], "executive_summary": executive_summary(ctx)},
        "findings": [finding_dict(f, ctx["domains"]) for f in ctx["findings"]],
    }, indent=2, default=str)


def finding_dict(f: SecurityFinding, domains: dict) -> dict:
    return {"id": str(f.id), "domain": domains.get(f.domain_id), "title": f.title, "category": f.category,
            "severity": f.severity.value, "confidence": f.confidence, "confidence_label": confidence_label(f.confidence),
            "classification": f.classification.value, "status": f.status.value, "description": f.description,
            "evidence": f.evidence, "affected_url": f.affected_url, "business_impact": f.business_impact,
            "remediation": f.remediation, "references": f.references, "first_seen_at": f.first_seen_at.isoformat(),
            "last_seen_at": f.last_seen_at.isoformat()}


def render_csv(ctx: dict) -> str:
    buf = io.StringIO()
    cols = ["domain", "title", "category", "severity", "confidence", "confidence_label", "classification", "status",
            "affected_url", "evidence", "business_impact", "remediation", "first_seen_at", "last_seen_at"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for f in ctx["findings"]:
        row = finding_dict(f, ctx["domains"])
        # Neutralize spreadsheet formula injection.
        w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v) for k, v in row.items()})
    return buf.getvalue()


def render_pdf(ctx: dict, path: str) -> None:
    ss = getSampleStyleSheet()
    navy = colors.HexColor("#0b1220")
    accent = colors.HexColor("#22d3ee")
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=navy, fontSize=18, spaceAfter=8)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=navy, fontSize=13, spaceBefore=10, spaceAfter=6)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], textColor=navy, fontSize=11, spaceBefore=6, spaceAfter=4)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13, alignment=TA_LEFT)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#475569"))
    mono = ParagraphStyle("m", parent=body, fontName="Courier", fontSize=8, leading=10, backColor=colors.HexColor("#f1f5f9"))

    def esc(t) -> str:
        return (str(t or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    org, rep = ctx["org"], ctx["report"]
    story = [
        Spacer(1, 30 * mm),
        Paragraph(f"<font color='#22d3ee' size=11>{esc(ctx['brand'])}</font>", body),
        Paragraph("Website Security Exposure Report", ParagraphStyle("t", parent=h1, fontSize=24, leading=28)),
        Paragraph(esc(org.name), ParagraphStyle("o", parent=h2, fontSize=16)),
        Spacer(1, 6 * mm),
        Paragraph(f"Report: {esc(rep.title)}<br/>Generated: {ctx['generated_at']:%Y-%m-%d %H:%M} UTC"
                  + (f"<br/>Prepared by: {esc(rep.researcher_name)}" if rep.researcher_name else ""), body),
        Spacer(1, 10 * mm),
        Paragraph(f"<b>Important:</b> {esc(DISCLAIMER)}", small),
        PageBreak(),
    ]
    a = ctx["assessment"]
    story += [Paragraph("1. Assessment overview", h2),
              Paragraph(f"Assessment: {esc(a.name) if a else 'All recorded observations'}. "
                        f"Domains in scope: {len(ctx['scope'])}. Observations reported: {len(ctx['findings'])}.", body)]
    p = ctx["profile"]
    org_rows = [["Organization", esc(org.name)], ["Website", esc(org.website)], ["Industry", esc(org.industry)],
                ["Country", esc(org.country)]]
    if p:
        org_rows += [["Security contact", esc(", ".join(c.value for c in ctx["contacts"][:3]) or "—")],
                     ["Disclosure policy", esc(p.vdp_url or "—")]]
    story += [Paragraph("2. Organization information", h2), _kv_table(org_rows)]
    story += [Paragraph("3. Authorized assessment scope", h2),
              _table([["Domain", "Basis", "Reference", "Valid", "Methods"]] +
                     [[esc(s["domain"]) + (" (+subdomains)" if s["include_subdomains"] else ""), esc(s["basis"].replace("_", " ")),
                       esc((s["reference"] or "")[:60]), f"{s['authorization_date']} – {s['expiration_date']}",
                       esc(", ".join(s["methods"]))] for s in ctx["scope"]], [35, 30, 45, 35, 35])]
    dt = f"{a.started_at:%Y-%m-%d %H:%M} – {a.completed_at:%Y-%m-%d %H:%M} UTC" if a and a.started_at and a.completed_at else "—"
    story += [Paragraph("4. Assessment date", h2), Paragraph(dt, body)]
    story += [Paragraph("5. Methodology", h2)] + [Paragraph("• " + esc(m), body) for m in METHODOLOGY]
    story += [Paragraph("6. Executive summary", h2), Paragraph(esc(executive_summary(ctx)), body)]
    story += [Paragraph("7. Findings summary", h2),
              _table([["Severity", "Count"]] + [[k.capitalize(), str(v)] for k, v in ctx["by_sev"].items()], [40, 20]),
              Spacer(1, 3 * mm),
              _table([["Classification", "Count"]] + [[CLASS_LABEL[k], str(v)] for k, v in ctx["by_class"].items()], [60, 20])]
    story += [PageBreak(), Paragraph("8. Individual findings", h2)]
    for i, f in enumerate(ctx["findings"], 1):
        col = SEV_COLORS[f.severity.value]
        block = [
            Paragraph(f"8.{i} {esc(f.title)}", h3),
            Paragraph(f"<font color='{col}'><b>{f.severity.value.upper()}</b></font> · Confidence {confidence_label(f.confidence)} "
                      f"({f.confidence:.2f}) · {CLASS_LABEL[f.classification.value]} · {esc(ctx['domains'].get(f.domain_id))}", small),
            Paragraph(esc(f.description), body),
            Paragraph("<b>Evidence (redacted)</b>", body), Paragraph(esc(f.evidence), mono),
            Paragraph(f"<b>Risk classification:</b> {f.severity.value.capitalize()}, {CLASS_LABEL[f.classification.value].lower()}", body),
            Paragraph(f"<b>Business impact:</b> {esc(f.business_impact)}", body),
            Paragraph(f"<b>Recommended remediation:</b> {esc(f.remediation)}", body),
        ]
        if f.references:
            block.append(Paragraph("<b>References:</b> " + "<br/>".join(esc(r) for r in f.references[:5]), small))
        block.append(Spacer(1, 4 * mm))
        story.append(KeepTogether(block[:4]))
        story += block[4:]
    story += [Paragraph("9. Evidence", h2),
              Paragraph("Evidence for each finding is included above in redacted form. Full secret values are never retained.", body)]
    for shot in ctx["screenshots"]:
        try:
            story += [Paragraph(f"Screenshot of {esc(shot['domain'])} (browser inspection)", small),
                      Image(shot["path"], width=160 * mm, height=100 * mm, kind="proportional")]
        except Exception:  # noqa: BLE001
            pass
    story += [Paragraph("10–12. Risk classification, business impact and remediation", h2),
              Paragraph("Each finding above lists its severity, confidence, classification, business impact and recommended "
                        "remediation. Severity levels: Critical (severe exposure requiring immediate professional review), High "
                        "(potentially serious exposure), Medium (weakness that should be addressed), Low (minor configuration "
                        "issue), Informational (observable information without demonstrated impact).", body)]
    refs = sorted({r for f in ctx["findings"] for r in (f.references or [])})
    story += [Paragraph("13. References", h2)] + [Paragraph(esc(r), small) for r in refs[:60]]
    story += [Paragraph("14. Limitations", h2)] + [Paragraph("• " + esc(x), body) for x in LIMITATIONS]
    story += [Paragraph("15. Authorization details", h2)]
    for s in ctx["scope"]:
        story.append(Paragraph(f"{esc(s['domain'])}: {esc(s['basis'].replace('_', ' '))}, authorized by {esc(s['authorized_by'] or '—')}, "
                               f"reference {esc(s['reference'] or '—')}, valid {s['authorization_date']} to {s['expiration_date']}, "
                               f"status {s['status']}.", body))
    story += [Spacer(1, 6 * mm), Paragraph(esc(DISCLAIMER), small)]

    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(navy)
        canvas.rect(0, A4[1] - 12 * mm, A4[0], 12 * mm, stroke=0, fill=1)
        canvas.setFillColor(accent)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(15 * mm, A4[1] - 8 * mm, ctx["brand"])
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(A4[0] - 15 * mm, A4[1] - 8 * mm, f"Confidential · {org.name}"[:80])
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15 * mm, 10 * mm, "Automated observations require human verification.")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=20 * mm, bottomMargin=18 * mm,
                            title=f"{ctx['brand']} report – {org.name}", author=ctx["brand"])
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)


def _table(rows, widths_mm):
    cell = ParagraphStyle("c", fontSize=8, leading=10)
    head = ParagraphStyle("hc", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    data = [[Paragraph(str(c), head) for c in rows[0]]] + [[Paragraph(str(c), cell) for c in r] for r in rows[1:]]
    t = Table(data, colWidths=[w * mm for w in widths_mm], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1220")),
                           ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _kv_table(rows):
    t = Table([[Paragraph(f"<b>{k}</b>", ParagraphStyle("k", fontSize=8.5)), Paragraph(str(v or "—"), ParagraphStyle("v", fontSize=8.5))]
               for k, v in rows], colWidths=[45 * mm, 135 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def generate(db: Session, report: Report, formats: list[str]) -> dict:
    s = get_settings()
    ctx = collect(db, report)
    folder = os.path.join(s.reports_dir, str(report.id))
    os.makedirs(folder, exist_ok=True)
    files = {}
    safe = "".join(c if c.isalnum() else "-" for c in ctx["org"].name.lower())[:40].strip("-") or "report"
    for fmt in formats:
        path = os.path.join(folder, f"exposurehunter-{safe}.{fmt}")
        if fmt == "html":
            open(path, "w", encoding="utf-8").write(render_html(ctx))
        elif fmt == "json":
            open(path, "w", encoding="utf-8").write(render_json(ctx))
        elif fmt == "csv":
            open(path, "w", encoding="utf-8", newline="").write(render_csv(ctx))
        elif fmt == "pdf":
            render_pdf(ctx, path)
        else:
            continue
        files[fmt] = path
    report.files = {**(report.files or {}), **files}
    report.finding_count = len(ctx["findings"])
    report.highest_severity = ctx["highest"]
    return files


def new_report_id() -> uuid.UUID:
    return uuid.uuid4()
