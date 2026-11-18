"""Checks on publicly observable HTTP behaviour. Each returns FindingDraft objects; nothing here
sends extra requests. Severity follows documentation/SEVERITY.md."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.core.crypto import sha256_hex

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"


@dataclass
class FindingDraft:
    check_id: str
    category: str
    title: str
    description: str
    severity: str
    confidence: float
    classification: str
    business_impact: str
    remediation: str
    evidence: str = ""
    affected_url: str | None = None
    references: list[str] = field(default_factory=list)
    key: str = ""  # distinguishes multiple findings of the same check (e.g. cookie name)

    @property
    def fingerprint(self) -> str:
        return sha256_hex(f"{self.check_id}|{self.key}")


def _hdr(headers: dict[str, str], name: str) -> str | None:
    return headers.get(name.lower())


def check_security_headers(url: str, headers: dict[str, str], is_html: bool, is_https: bool) -> list[FindingDraft]:
    out: list[FindingDraft] = []
    if is_html:
        csp = _hdr(headers, "content-security-policy")
        csp_ro = _hdr(headers, "content-security-policy-report-only")
        if not csp:
            out.append(FindingDraft(
                "missing-csp", "headers", "Missing Content-Security-Policy header",
                "The page does not send a Content-Security-Policy header" + (" (only a report-only policy is present)." if csp_ro else "."),
                "medium", 0.95, "confirmed_misconfiguration",
                "Without CSP, an injected script (for example via XSS or a compromised third-party script) runs with full access to the page and its users' sessions.",
                "Define a Content-Security-Policy that restricts script sources (start with default-src 'self'; script-src 'self' plus required hosts), test in report-only mode, then enforce.",
                evidence=f"GET {url} -> no Content-Security-Policy header", affected_url=url,
                references=[MDN + "Content-Security-Policy", OWASP_HEADERS]))
        elif re.search(r"script-src[^;]*'unsafe-inline'", csp) and "nonce-" not in csp and "strict-dynamic" not in csp:
            out.append(FindingDraft(
                "weak-csp-unsafe-inline", "headers", "Content-Security-Policy allows inline scripts",
                "The CSP permits 'unsafe-inline' scripts without nonces or hashes, which removes most of its XSS protection.",
                "low", 0.85, "confirmed_misconfiguration",
                "Injected inline scripts would still execute despite the policy.",
                "Replace 'unsafe-inline' with nonces or hashes for required inline scripts.",
                evidence=f"Content-Security-Policy: {csp[:300]}", affected_url=url, references=[MDN + "Content-Security-Policy/script-src"]))
        if not _hdr(headers, "x-frame-options") and not (csp and "frame-ancestors" in csp):
            out.append(FindingDraft(
                "missing-frame-protection", "headers", "No clickjacking protection",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive is set.",
                "low", 0.9, "confirmed_misconfiguration",
                "The site can be embedded in a frame on another site, enabling clickjacking against logged-in users.",
                "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY/SAMEORIGIN).",
                evidence=f"GET {url} -> no X-Frame-Options or frame-ancestors", affected_url=url, references=[MDN + "X-Frame-Options"]))
    if is_https:
        hsts = _hdr(headers, "strict-transport-security")
        if not hsts:
            out.append(FindingDraft(
                "missing-hsts", "headers", "Missing Strict-Transport-Security header",
                "The HTTPS response does not include HSTS, so browsers may still try plain HTTP first.",
                "medium", 0.95, "confirmed_misconfiguration",
                "Users on hostile networks can be downgraded to HTTP and have traffic intercepted (SSL stripping).",
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains once all subdomains support HTTPS.",
                evidence=f"GET {url} -> no Strict-Transport-Security header", affected_url=url,
                references=[MDN + "Strict-Transport-Security", "https://hstspreload.org/"]))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15552000:
                out.append(FindingDraft(
                    "weak-hsts", "headers", "Strict-Transport-Security max-age is short",
                    "HSTS is present but max-age is below 180 days.", "low", 0.9, "confirmed_misconfiguration",
                    "Protection lapses quickly for returning visitors.", "Use max-age of at least 31536000 (one year).",
                    evidence=f"Strict-Transport-Security: {hsts[:200]}", affected_url=url, references=[MDN + "Strict-Transport-Security"]))
    if (_hdr(headers, "x-content-type-options") or "").lower() != "nosniff":
        out.append(FindingDraft(
            "missing-xcto", "headers", "Missing X-Content-Type-Options: nosniff",
            "The response does not tell browsers to disable MIME type sniffing.", "low", 0.95, "confirmed_misconfiguration",
            "Browsers may interpret uploaded or mislabeled files as scripts or HTML.",
            "Send X-Content-Type-Options: nosniff on all responses.",
            evidence=f"GET {url} -> X-Content-Type-Options: {_hdr(headers, 'x-content-type-options') or 'absent'}",
            affected_url=url, references=[MDN + "X-Content-Type-Options"]))
    if is_html and not _hdr(headers, "referrer-policy"):
        out.append(FindingDraft(
            "missing-referrer-policy", "headers", "Missing Referrer-Policy header",
            "No Referrer-Policy is set; browsers fall back to their default.", "low", 0.9, "confirmed_misconfiguration",
            "Full URLs, which can contain tokens or personal data in query strings, may leak to third-party sites.",
            "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
            evidence=f"GET {url} -> no Referrer-Policy header", affected_url=url, references=[MDN + "Referrer-Policy"]))
    if is_html and not _hdr(headers, "permissions-policy"):
        out.append(FindingDraft(
            "missing-permissions-policy", "headers", "Missing Permissions-Policy header",
            "No Permissions-Policy restricts powerful browser features such as camera, microphone and geolocation.",
            "low", 0.85, "confirmed_misconfiguration",
            "Embedded or injected content could request sensitive browser features.",
            "Send a Permissions-Policy that disables unused features, e.g. camera=(), microphone=(), geolocation=().",
            evidence=f"GET {url} -> no Permissions-Policy header", affected_url=url, references=[MDN + "Permissions-Policy"]))
    return out


def check_disclosure_headers(url: str, headers: dict[str, str]) -> list[FindingDraft]:
    out = []
    banners = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        v = _hdr(headers, name)
        if v and re.search(r"\d", v):
            banners.append(f"{name}: {v[:120]}")
    if banners:
        out.append(FindingDraft(
            "version-disclosure", "information", "Software version disclosed in response headers",
            "Response headers reveal software names and version numbers.", "informational", 0.9, "informational",
            "Version details help attackers match known vulnerabilities to your stack; on their own they are not a vulnerability.",
            "Remove or genericize version numbers in Server and X-Powered-By headers.",
            evidence="; ".join(banners), affected_url=url, references=[OWASP_HEADERS]))
    debug = [h for h in ("x-debug-token", "x-debug-token-link", "x-symfony-profiler", "x-debug", "x-runtime", "x-clockwork")
             if _hdr(headers, h)]
    if debug:
        out.append(FindingDraft(
            "debug-headers", "exposure", "Debug or profiler headers present",
            "The response includes headers typically emitted by framework debug or profiling tools.", "medium", 0.7,
            "potential_exposure",
            "Debug tooling in production can reveal internal paths, queries, configuration and timing data.",
            "Disable debug mode and profilers in production and remove these headers.",
            evidence="Headers present: " + ", ".join(debug), affected_url=url,
            references=["https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"]))
    return out


def check_cookies(url: str, header_list: list[tuple[str, str]], is_https: bool) -> list[FindingDraft]:
    out = []
    for k, v in header_list:
        if k != "set-cookie":
            continue
        name = v.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in v.split(";")[1:]]
        flags = {a.split("=")[0] for a in attrs}
        samesite = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), None)
        problems = []
        if is_https and "secure" not in flags:
            problems.append("missing Secure")
        sessionish = bool(re.search(r"(?i)sess|auth|token|sid|jwt|login|remember", name))
        if sessionish and "httponly" not in flags:
            problems.append("missing HttpOnly")
        if samesite is None:
            problems.append("no SameSite attribute")
        elif samesite == "none" and "secure" not in flags:
            problems.append("SameSite=None without Secure")
        if not problems:
            continue
        sev = "medium" if sessionish and ("missing HttpOnly" in problems or "missing Secure" in problems) else "low"
        out.append(FindingDraft(
            "insecure-cookie", "cookies", f"Cookie '{name}' set with weak attributes",
            f"The cookie '{name}' is {', '.join(problems)}.", sev, 0.9, "confirmed_misconfiguration",
            "Session cookies without Secure/HttpOnly/SameSite are easier to steal via network interception, XSS, or cross-site requests.",
            "Set Secure, HttpOnly (for cookies not needed by JavaScript) and SameSite=Lax or Strict.",
            evidence=f"Set-Cookie: {name}=<value redacted>; " + "; ".join(attrs)[:300], affected_url=url, key=name,
            references=[MDN + "Set-Cookie"]))
    return out


def check_https_redirect(http_url: str, status: int | None, redirects: list[tuple[int, str]], https_ok: bool, error: str | None) -> list[FindingDraft]:
    if status is None and not redirects:
        return []  # port 80 closed or unreachable: nothing to report
    first = redirects[0][1] if redirects else ""
    if first.startswith("https://"):
        return []
    if not https_ok:
        return [FindingDraft(
            "no-https", "transport", "Website is not available over HTTPS",
            "The site responds over HTTP but HTTPS is unavailable or failed.", "high", 0.85, "confirmed_misconfiguration",
            "All traffic, including logins and form data, can be read or modified in transit.",
            "Install a TLS certificate (e.g. Let's Encrypt) and redirect all HTTP traffic to HTTPS.",
            evidence=f"GET {http_url} -> {status}; HTTPS failed", affected_url=http_url,
            references=["https://letsencrypt.org/getting-started/"])]
    return [FindingDraft(
        "no-https-redirect", "transport", "HTTP does not redirect to HTTPS",
        "Requests over plain HTTP are served directly instead of being redirected to HTTPS.", "medium", 0.9,
        "confirmed_misconfiguration",
        "Visitors who type the address or follow old links use an unencrypted connection.",
        "Return a 301 redirect from every HTTP URL to its HTTPS equivalent and enable HSTS.",
        evidence=f"GET {http_url} -> {status}" + (f", redirects to {first}" if first else ", no redirect"),
        affected_url=http_url, references=[MDN + "Strict-Transport-Security"])]


DIR_LISTING_RX = re.compile(r"(?i)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]")
DEBUG_PAGE_RX = re.compile(
    r"(?i)(?:Traceback \(most recent call last\)|You're seeing this error because you have <code>DEBUG = True|"
    r"Whoops! There was an error|Symfony Exception|Stack trace:\s*#0|Server Error in '/' Application|"
    r"<b>(?:Fatal error|Warning|Parse error)</b>:|org\.springframework\.|java\.lang\.\w+Exception|Laravel\s+[\d.]+\s+exception)"
)


def check_body_indicators(url: str, body: str, content_type: str) -> list[FindingDraft]:
    out = []
    if "html" in content_type and DIR_LISTING_RX.search(body[:20000]):
        out.append(FindingDraft(
            "directory-listing", "exposure", "Directory listing enabled",
            "A fetched page is an automatically generated directory index.", "medium", 0.85, "confirmed_misconfiguration",
            "Directory listings reveal file names that were not meant to be linked, including backups or configuration files.",
            "Disable automatic indexes (nginx: autoindex off; Apache: Options -Indexes).",
            evidence=f"{url} returned an 'Index of' page", affected_url=url, key=url,
            references=["https://cwe.mitre.org/data/definitions/548.html"]))
    m = DEBUG_PAGE_RX.search(body[:200000])
    if m:
        out.append(FindingDraft(
            "debug-output", "exposure", "Debug output or stack trace in public response",
            "A public response contains text typical of framework debug pages or stack traces.", "medium", 0.65,
            "potential_exposure",
            "Stack traces and debug pages can disclose file paths, library versions, configuration and sometimes data.",
            "Turn off debug mode in production and serve generic error pages.",
            evidence=f"{url} contains '{m.group(0)[:80]}'", affected_url=url, key=url,
            references=["https://cwe.mitre.org/data/definitions/209.html"]))
    return out


def source_map_finding(js_url: str, map_url: str, status: int | None, size: int | None) -> FindingDraft:
    return FindingDraft(
        "public-source-map", "exposure", "JavaScript source map publicly accessible",
        "A source map for a production script is downloadable, exposing the original unminified source.", "low", 0.9,
        "confirmed_misconfiguration",
        "Original source makes it easier to find logic flaws, hidden endpoints and comments; it may include secrets if any were bundled.",
        "Stop deploying .map files to production, or restrict them to internal error-monitoring tools.",
        evidence=f"{map_url} -> HTTP {status}" + (f", {size} bytes" if size else "") + f" (referenced by {js_url})",
        affected_url=map_url, key=map_url, references=["https://developer.mozilla.org/en-US/docs/Glossary/Source_map"])


def informational_file_findings(robots: dict | None, sitemap: dict | None, sectxt: dict | None, base: str) -> list[FindingDraft]:
    out = []
    if robots and robots.get("status") == 200:
        dis = robots.get("disallow", [])
        out.append(FindingDraft(
            "robots-txt", "information", "robots.txt is published", "robots.txt is publicly accessible (normal and expected).",
            "informational", 1.0, "informational",
            "Disallowed paths are visible to anyone; avoid relying on robots.txt to hide sensitive areas.",
            "No action needed. Do not list secret paths in robots.txt.",
            evidence=f"{len(dis)} Disallow entries" + (f", e.g. {', '.join(dis[:5])}" if dis else ""),
            affected_url=base + "/robots.txt", references=["https://www.rfc-editor.org/rfc/rfc9309"]))
    if sitemap and sitemap.get("status") == 200:
        out.append(FindingDraft(
            "sitemap-xml", "information", "sitemap.xml is published", "A sitemap is publicly accessible (normal and expected).",
            "informational", 1.0, "informational", "None by itself.", "No action needed.",
            evidence=f"{sitemap.get('url_count', 0)} URLs listed", affected_url=sitemap.get("url")))
    if not sectxt or sectxt.get("status") != 200:
        out.append(FindingDraft(
            "missing-security-txt", "information", "No security.txt published",
            "No /.well-known/security.txt file was found.", "low", 0.9, "confirmed_misconfiguration",
            "Researchers have no documented way to report vulnerabilities, so reports may go unanswered or be sent publicly.",
            "Publish /.well-known/security.txt with Contact and Expires fields (RFC 9116).",
            evidence=f"GET {base}/.well-known/security.txt -> {sectxt.get('status') if sectxt else 'no response'}",
            affected_url=base + "/.well-known/security.txt", references=["https://www.rfc-editor.org/rfc/rfc9116", "https://securitytxt.org/"]))
    else:
        out.append(FindingDraft(
            "security-txt", "information", "security.txt is published", "A security.txt file documents how to report vulnerabilities.",
            "informational", 1.0, "informational", "Positive: a disclosure channel exists.", "Keep the Expires date current.",
            evidence="Contacts: " + ", ".join(sectxt.get("contact", [])[:3]), affected_url=sectxt.get("url")))
        if sectxt.get("expired"):
            out.append(FindingDraft(
                "security-txt-expired", "information", "security.txt has expired", "The Expires field of security.txt is in the past.",
                "low", 0.95, "confirmed_misconfiguration", "Researchers may treat the contact details as stale.",
                "Update the Expires field (and contacts) in security.txt.", evidence=f"Expires: {sectxt.get('expires')}",
                affected_url=sectxt.get("url"), references=["https://www.rfc-editor.org/rfc/rfc9116"]))
    return out
