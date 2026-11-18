"""Passive website discovery for one authorized domain.

Requests made (all GET/HEAD, all inside scope, all paced, all through SafeFetcher):
  /  (https and http), /robots.txt, /sitemap.xml (+ sitemaps listed in robots), /.well-known/security.txt,
  same-scope pages linked from the homepage or sitemap (up to SCANNER_MAX_PAGES), same-scope scripts
  (up to SCANNER_MAX_SCRIPTS), source maps referenced by those scripts (HEAD), and a short list of
  well-known API documentation paths. Nothing else: no wordlists, no parameter fuzzing, no payloads.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from app.core.config import get_settings
from app.core.crypto import sha256_hex
from app.scanners.passive import tech
from app.scanners.safe_http import FetchResult, SafeFetcher

API_DOC_PATHS = ["/openapi.json", "/swagger.json", "/swagger-ui/", "/swagger-ui.html", "/api-docs", "/v3/api-docs"]
POLICY_HINTS = {
    "privacy_policy_url": re.compile(r"(?i)privacy|datenschutz|confidentialit"),
    "terms_url": re.compile(r"(?i)terms|conditions|\btos\b|legal|agb|nutzungsbedingungen"),
    "contact_url": re.compile(r"(?i)contact|kontakt|get in touch"),
    "about_url": re.compile(r"(?i)about|über uns|company|who we are"),
    "vdp_url": re.compile(r"(?i)responsible disclosure|vulnerability disclosure|bug bounty|security policy|report a vulnerability"),
}


@dataclass
class FetchedFile:
    url: str
    kind: str  # page | script | inline_script | robots | sitemap | security_txt | api_doc
    status: int | None
    content_type: str
    text: str
    headers: dict[str, str]
    etag: str | None = None
    last_modified: str | None = None
    content_hash: str | None = None
    size: int = 0
    truncated: bool = False
    title: str | None = None
    source_map: str | None = None


@dataclass
class DiscoveryResult:
    domain: str
    base_url: str | None = None
    https_ok: bool = False
    home: FetchResult | None = None
    http_home: FetchResult | None = None
    files: list[FetchedFile] = field(default_factory=list)
    profile: dict = field(default_factory=dict)
    source_maps: list[dict] = field(default_factory=list)
    api_docs: list[dict] = field(default_factory=list)
    robots: dict | None = None
    sitemap: dict | None = None
    security_txt: dict | None = None
    subdomain_refs: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    request_count: int = 0
    tls_verify_failed: str | None = None


def _ctype(r: FetchResult) -> str:
    return (r.headers.get("content-type") or "").lower()


def _same_url(u: str, prefer_https: bool = False) -> str:
    p = urlsplit(u)
    scheme = "https" if prefer_https and p.scheme == "http" and p.port in (None, 80) else p.scheme
    netloc = p.netloc.lower()
    if scheme == "https" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    return urlunsplit((scheme, netloc, p.path or "/", p.query, ""))


ROLE_LOCALPARTS = {"info", "contact", "hello", "office", "sales", "support", "help", "security", "secops", "psirt", "cert",
                   "abuse", "privacy", "dpo", "legal", "admin", "enquiries", "inquiries", "team", "service", "mail", "kontakt",
                   "press", "media", "careers", "jobs", "billing", "webmaster"}


def _is_role_mailbox(email: str, domain: str) -> bool:
    """Only organizational role mailboxes on the organization's own domain; personal addresses are dropped."""
    local, _, host = email.partition("@")
    root = ".".join(domain.split(".")[-2:])
    return local in ROLE_LOCALPARTS and (host == domain or host.endswith("." + root) or host == root)


def parse_security_txt(text: str) -> dict:
    out: dict = {"contact": [], "policy": [], "encryption": [], "acknowledgments": [], "hiring": [], "preferred_languages": None,
                 "expires": None, "canonical": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k in ("contact", "policy", "encryption", "acknowledgments", "hiring", "canonical"):
            out[k].append(v[:500])
        elif k == "expires":
            out["expires"] = v[:100]
        elif k == "preferred-languages":
            out["preferred_languages"] = v[:100]
    if out["expires"]:
        try:
            exp = datetime.fromisoformat(out["expires"].replace("Z", "+00:00"))
            out["expired"] = exp < datetime.now(timezone.utc)
        except ValueError:
            out["expired"] = None
    return out


def parse_robots(text: str) -> dict:
    dis, sitemaps = [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.lower().startswith("disallow:"):
            v = line.split(":", 1)[1].strip()
            if v:
                dis.append(v[:300])
        elif line.lower().startswith("sitemap:"):
            sitemaps.append(line.split(":", 1)[1].strip())
    return {"disallow": dis[:200], "sitemaps": sitemaps[:10]}


def discover(fetcher: SafeFetcher, domain: str, previous_assets: dict[str, dict] | None = None) -> DiscoveryResult:
    """`previous_assets` maps URL -> {etag, last_modified, content_hash} for conditional requests."""
    s = get_settings()
    prev = previous_assets or {}
    res = DiscoveryResult(domain=domain)
    in_scope = fetcher.guard.host_in_scope

    def get(url: str, kind: str, max_bytes: int | None = None, conditional: bool = False) -> FetchResult:
        hdrs = {}
        p = prev.get(url) if conditional else None
        if p:
            if p.get("etag"):
                hdrs["if-none-match"] = p["etag"]
            if p.get("last_modified"):
                hdrs["if-modified-since"] = p["last_modified"]
        r = fetcher.fetch(url, extra_headers=hdrs, max_bytes=max_bytes)
        if r.error and not r.blocked:
            res.errors.append(f"{url}: {r.error}")
        return r

    def keep(r: FetchResult, kind: str, text: str | None = None) -> FetchedFile:
        body_text = text if text is not None else r.text
        ff = FetchedFile(
            url=r.final_url, kind=kind, status=r.status, content_type=_ctype(r), text=body_text, headers=r.headers,
            etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"),
            content_hash=sha256_hex(r.body) if r.body else None, size=len(r.body), truncated=r.truncated,
        )
        res.files.append(ff)
        return ff

    # ---- homepage over HTTPS and HTTP ----
    home = get(f"https://{domain}/", "page")
    res.home = home
    res.https_ok = home.ok and home.status is not None and home.status < 500
    res.tls_verify_failed = home.tls_verify_failed
    res.http_home = fetcher.fetch(f"http://{domain}/", max_bytes=65536)
    base_resp = home if res.https_ok else res.http_home
    if not base_resp.ok:
        res.errors.append(f"homepage unreachable: {home.error or res.http_home.error}")
        res.request_count = fetcher.request_count
        return res
    parts = urlsplit(base_resp.final_url)
    res.base_url = f"{parts.scheme}://{parts.netloc}"
    base = res.base_url

    # ---- robots, sitemap, security.txt ----
    rb = get(base + "/robots.txt", "robots", max_bytes=500_000)
    if rb.ok and rb.status == 200 and "html" not in _ctype(rb):
        res.robots = {"status": 200, **parse_robots(rb.text)}
        keep(rb, "robots")
    else:
        res.robots = {"status": rb.status}
    sitemap_urls: list[str] = []
    sm_candidates = [u for u in (res.robots or {}).get("sitemaps", []) if in_scope(urlsplit(u).hostname)] or [base + "/sitemap.xml"]
    for smu in sm_candidates[:3]:
        sm = get(smu, "sitemap", max_bytes=2_000_000)
        if sm.ok and sm.status == 200 and ("xml" in _ctype(sm) or sm.text.lstrip().startswith("<?xml") or "<urlset" in sm.text):
            locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm.text)
            sitemap_urls.extend(locs)
            res.sitemap = {"status": 200, "url": sm.final_url, "url_count": len(locs)}
            keep(sm, "sitemap")
            break
    if res.sitemap is None:
        res.sitemap = {"status": None}
    st = get(base + "/.well-known/security.txt", "security_txt", max_bytes=100_000)
    if not (st.ok and st.status == 200 and "html" not in _ctype(st)):
        st = get(base + "/security.txt", "security_txt", max_bytes=100_000)
    if st.ok and st.status == 200 and "html" not in _ctype(st) and "contact:" in st.text.lower():
        res.security_txt = {"status": 200, "url": st.final_url, **parse_security_txt(st.text)}
        keep(st, "security_txt")
    else:
        res.security_txt = {"status": st.status}

    # ---- crawl in-scope pages ----
    queue: list[str] = [base_resp.final_url]
    seen: set[str] = set()
    script_urls: list[str] = []
    policy: dict[str, str] = {}
    mailtos: set[str] = set()
    pages_html: list[tuple[str, str]] = []
    for u in sitemap_urls[:200]:
        if in_scope(urlsplit(u).hostname):
            queue.append(u)

    https = base.startswith("https://")
    while queue and len(seen) < s.scanner_max_pages:
        url = _same_url(queue.pop(0), https)
        if url in seen:
            continue
        seen.add(url)
        r = base_resp if url == _same_url(base_resp.final_url, https) else get(url, "page")
        if not r.ok or r.status is None or "html" not in _ctype(r):
            continue
        html = r.text
        ff = keep(r, "page", html)
        pages_html.append((r.final_url, html))
        soup = BeautifulSoup(html, "lxml")
        ff.title = (soup.title.string or "").strip()[:500] if soup.title and soup.title.string else None
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith("mailto:"):
                mailtos.add(href[7:].split("?")[0].strip().lower())
                continue
            absu = urljoin(r.final_url, href)
            h = urlsplit(absu).hostname
            label = (a.get_text(" ", strip=True) or "") + " " + href
            for key, rx in POLICY_HINTS.items():
                if key not in policy and rx.search(label) and in_scope(h):
                    policy[key] = absu.split("#")[0]
            if in_scope(h) and urlsplit(absu).scheme in ("http", "https") and not re.search(r"\.(?:pdf|zip|jpg|png|gif|svg|mp4|docx?|xlsx?)$", absu, re.I):
                if len(queue) < 500:
                    queue.append(absu)
        for sc in soup.find_all("script"):
            src = sc.get("src")
            if src:
                su = _same_url(urljoin(r.final_url, src.strip()), https)
                if su not in script_urls:
                    script_urls.append(su)
            elif sc.string and len(sc.string.strip()) > 20:
                res.files.append(FetchedFile(url=r.final_url + "#inline", kind="inline_script", status=r.status,
                                             content_type="text/javascript", text=sc.string[:500_000], headers={},
                                             content_hash=sha256_hex(sc.string)))

    # ---- scripts (in scope only) and their source maps ----
    fetched_scripts = 0
    for su in script_urls:
        if fetched_scripts >= s.scanner_max_scripts:
            break
        if not in_scope(urlsplit(su).hostname):
            continue
        fetched_scripts += 1
        r = get(su, "script", conditional=True)
        if not r.ok:
            continue
        if r.not_modified:
            pm = prev.get(su, {})
            res.files.append(FetchedFile(url=su, kind="script", status=304, content_type="", text="", headers=r.headers,
                                         etag=pm.get("etag"), content_hash=pm.get("content_hash"), source_map=pm.get("source_map")))
            if pm.get("source_map"):
                mr = fetcher.fetch(pm["source_map"], method="HEAD")
                if mr.ok and mr.status == 200:
                    res.source_maps.append({"js_url": su, "map_url": pm["source_map"], "status": 200,
                                            "size": int(mr.headers.get("content-length") or 0) or None})
            continue
        if r.status != 200:
            continue
        js = r.text
        js_ff = keep(r, "script", js)
        m = re.search(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)\s*$", js[-2000:], re.M)
        map_ref = m.group(1) if m else r.headers.get("sourcemap") or r.headers.get("x-sourcemap")
        if map_ref and not map_ref.startswith("data:"):
            mu = urljoin(r.final_url, map_ref)
            js_ff.source_map = mu
            if in_scope(urlsplit(mu).hostname):
                mr = fetcher.fetch(mu, method="HEAD")
                if mr.ok and mr.status == 200:
                    res.source_maps.append({"js_url": r.final_url, "map_url": mu, "status": 200,
                                            "size": int(mr.headers.get("content-length") or 0) or None})

    # ---- well-known API documentation paths ----
    for path in API_DOC_PATHS:
        r = get(base + path, "api_doc", max_bytes=500_000)
        if r.ok and r.status == 200:
            body = r.text[:5000].lower()
            if any(k in body for k in ('"openapi"', '"swagger"', "swagger-ui", "redoc", '"paths"')):
                res.api_docs.append({"url": r.final_url, "status": 200, "content_type": _ctype(r)})
                keep(r, "api_doc")

    # ---- profile ----
    home_html = pages_html[0][1] if pages_html else ""
    soup = BeautifulSoup(home_html, "lxml") if home_html else None

    def meta(name: str) -> str | None:
        if not soup:
            return None
        t = soup.find("meta", attrs={"name": name}) or soup.find("meta", attrs={"property": name})
        return (t.get("content") or "").strip()[:1000] if t else None

    all_text = "\n".join(f.text[:300_000] for f in res.files if f.text)
    subs = sorted({h.lower() for h in re.findall(r"\b((?:[a-z0-9-]+\.)+" + re.escape(domain) + r")\b", all_text, re.I)} - {domain})
    res.subdomain_refs = subs[:200]
    res.profile = {
        "base_url": base,
        "title": (soup.title.string.strip()[:500] if soup and soup.title and soup.title.string else None),
        "description": meta("description") or meta("og:description"),
        "site_name": meta("og:site_name") or meta("application-name"),
        "http_status": base_resp.status,
        "https_available": res.https_ok,
        "http_redirects_to_https": bool(res.http_home and res.http_home.redirects and res.http_home.redirects[0][1].startswith("https://")),
        "server": base_resp.headers.get("server"),
        "technologies": tech.detect(base_resp.headers, home_html),
        "security_txt": res.security_txt,
        "robots": {k: v for k, v in (res.robots or {}).items() if k != "disallow"} | {"disallow_count": len((res.robots or {}).get("disallow", []))},
        "sitemap": res.sitemap,
        "public_emails": sorted(e for e in mailtos if _is_role_mailbox(e, domain))[:50],
        "subdomain_references": res.subdomain_refs[:50],
        "pages_crawled": len(pages_html),
        "scripts_analyzed": fetched_scripts,
        "source_maps": len(res.source_maps),
        "api_docs": [d["url"] for d in res.api_docs],
        "tls_verify_failed": res.tls_verify_failed,
        **policy,
    }
    res.request_count = fetcher.request_count
    return res
