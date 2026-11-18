"""Organization profile from the company's own public website. Only role mailboxes on the
organization's domain are kept (info@, security@...); personal addresses are discarded."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from app.scanners.passive.discovery import DiscoveryResult

ROLE_MAILBOXES = {"info", "contact", "hello", "office", "sales", "support", "help", "security", "secops", "psirt", "cert",
                  "abuse", "privacy", "dpo", "legal", "admin", "enquiries", "inquiries", "team", "service", "mail", "kontakt"}
INDUSTRY_KEYWORDS = {
    "E-commerce / Retail": ["shop", "store", "cart", "checkout", "retail", "products", "e-commerce", "ecommerce"],
    "Finance": ["bank", "finance", "payments", "insurance", "invest", "loan", "fintech", "trading", "accounting"],
    "Healthcare": ["health", "clinic", "medical", "hospital", "patient", "pharma", "dental", "care"],
    "Software / SaaS": ["saas", "software", "platform", "api", "developers", "cloud", "app"],
    "Education": ["school", "university", "course", "learning", "education", "academy", "students"],
    "Hospitality / Travel": ["hotel", "travel", "booking", "restaurant", "tour", "flights"],
    "Manufacturing / Industrial": ["manufactur", "industrial", "factory", "engineering", "machinery"],
    "Marketing / Media": ["agency", "marketing", "media", "advertising", "design", "creative", "news"],
    "Legal / Professional services": ["law firm", "attorney", "lawyer", "consulting", "consultancy", "accountants"],
    "Real estate": ["real estate", "property", "properties", "realtor", "apartments"],
    "Non-profit": ["non-profit", "nonprofit", "charity", "foundation", "donate"],
}
CCTLD_COUNTRY = {"de": "Germany", "fr": "France", "uk": "United Kingdom", "nl": "Netherlands", "es": "Spain", "it": "Italy",
                 "ch": "Switzerland", "at": "Austria", "be": "Belgium", "se": "Sweden", "no": "Norway", "dk": "Denmark",
                 "fi": "Finland", "pl": "Poland", "pt": "Portugal", "ie": "Ireland", "ca": "Canada", "au": "Australia",
                 "nz": "New Zealand", "in": "India", "jp": "Japan", "br": "Brazil", "mx": "Mexico", "za": "South Africa",
                 "sg": "Singapore", "us": "United States"}


def _jsonld_orgs(html: str) -> list[dict]:
    out = []
    soup = BeautifulSoup(html, "lxml")
    for tag in soup.find_all("script", attrs={"type": "application/ld+json"}):
        try:
            data = json.loads(tag.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        items = data if isinstance(data, list) else data.get("@graph", [data]) if isinstance(data, dict) else []
        for it in items:
            if isinstance(it, dict) and str(it.get("@type", "")).lower() in (
                "organization", "corporation", "localbusiness", "store", "onlinestore", "ngo", "educationalorganization"
            ):
                out.append(it)
    return out


def build_profile(res: DiscoveryResult, organization_domain: str) -> dict:
    p = res.profile or {}
    pages = [f for f in res.files if f.kind == "page"]
    home_html = pages[0].text if pages else ""
    conf: dict[str, float] = {}
    src: dict[str, str] = {}
    prof: dict = {"website": p.get("base_url")}
    home_url = p.get("base_url")

    orgs = _jsonld_orgs(home_html) if home_html else []
    org = orgs[0] if orgs else {}
    if org.get("name"):
        prof["company_name"], conf["company_name"], src["company_name"] = str(org["name"])[:300], 0.9, home_url
    elif p.get("site_name"):
        prof["company_name"], conf["company_name"], src["company_name"] = p["site_name"][:300], 0.7, home_url
    elif p.get("title"):
        prof["company_name"] = re.split(r"\s[|\-–—:]\s", p["title"])[0][:300]
        conf["company_name"], src["company_name"] = 0.4, home_url

    desc = org.get("description") or p.get("description")
    if desc:
        prof["description"], conf["description"], src["description"] = str(desc)[:2000], 0.7, home_url

    text = " ".join([prof.get("company_name") or "", desc or "", p.get("title") or ""]).lower()
    scores = {ind: sum(text.count(k) for k in kws) for ind, kws in INDUSTRY_KEYWORDS.items()}
    best = max(scores.items(), key=lambda kv: kv[1])
    if best[1] > 0:
        prof["industry"], conf["industry"], src["industry"] = best[0], min(0.6, 0.25 + 0.1 * best[1]), "keyword heuristic"

    emails = set(p.get("public_emails", []))
    for e in re.findall(r"[A-Za-z0-9._%+-]+@" + re.escape(organization_domain) + r"\b", home_html):
        emails.add(e.lower())
    role = sorted(e for e in emails if e.split("@")[0] in ROLE_MAILBOXES and e.endswith("@" + organization_domain))
    business = next((e for e in role if e.split("@")[0] in ("info", "contact", "hello", "office", "sales")), role[0] if role else None)
    if business:
        prof["business_email"], conf["business_email"], src["business_email"] = business, 0.75, home_url
    if p.get("contact_url"):
        prof["contact_page"], conf["contact_page"], src["contact_page"] = p["contact_url"], 0.8, home_url

    contacts: list[dict] = []
    st = res.security_txt or {}
    if st.get("status") == 200:
        prof["security_txt"] = {k: v for k, v in st.items() if k != "status"}
        for c in st.get("contact", []):
            ctype = "security_txt_email" if c.lower().startswith("mailto:") else "security_txt_url"
            contacts.append({"contact_type": ctype, "value": c.replace("mailto:", "")[:1000], "source_url": st.get("url"),
                             "confidence": 0.95, "preferred": True})
        if st.get("policy"):
            prof["vdp_url"], conf["vdp_url"], src["vdp_url"] = st["policy"][0], 0.95, st.get("url")
    if "vdp_url" not in prof and p.get("vdp_url"):
        prof["vdp_url"], conf["vdp_url"], src["vdp_url"] = p["vdp_url"], 0.6, home_url
    if prof.get("vdp_url"):
        contacts.append({"contact_type": "vdp", "value": prof["vdp_url"], "source_url": src["vdp_url"],
                         "confidence": conf["vdp_url"], "preferred": not contacts})
    for e in role:
        if e.split("@")[0] in ("security", "secops", "psirt", "cert", "abuse"):
            contacts.append({"contact_type": "role_email", "value": e, "source_url": home_url, "confidence": 0.7,
                             "preferred": not contacts})
    if not contacts and prof.get("contact_page"):
        contacts.append({"contact_type": "contact_page", "value": prof["contact_page"], "source_url": home_url,
                         "confidence": 0.5, "preferred": True})

    same_as = org.get("sameAs") or []
    same_as = same_as if isinstance(same_as, list) else [same_as]
    li = next((u for u in same_as if "linkedin.com/company/" in str(u)), None)
    if not li:
        m = re.search(r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/company/[A-Za-z0-9_.%-]+/?", home_html)
        li = m.group(0) if m else None
    if li:
        prof["linkedin_url"], conf["linkedin_url"], src["linkedin_url"] = str(li)[:500], 0.8 if same_as else 0.65, home_url

    addr = org.get("address")
    if isinstance(addr, dict):
        parts = [addr.get(k) for k in ("streetAddress", "postalCode", "addressLocality", "addressRegion", "addressCountry")]
        prof["address"] = ", ".join(str(x) for x in parts if x and not isinstance(x, dict))[:1000] or None
        if prof["address"]:
            conf["address"], src["address"] = 0.8, home_url
        c = addr.get("addressCountry")
        c = c.get("name") if isinstance(c, dict) else c
        if c:
            prof["country"], conf["country"], src["country"] = str(c)[:80], 0.8, home_url
    if "country" not in prof:
        tld = organization_domain.rsplit(".", 1)[-1]
        if tld in CCTLD_COUNTRY:
            prof["country"], conf["country"], src["country"] = CCTLD_COUNTRY[tld], 0.4, "country-code TLD"

    prof["field_confidence"] = conf
    prof["sources"] = src
    prof["contacts"] = contacts
    return prof


def host_of(url: str | None) -> str | None:
    return urlsplit(url).hostname if url else None
