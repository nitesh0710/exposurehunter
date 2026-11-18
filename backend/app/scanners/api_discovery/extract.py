"""Find API references in public HTML/JavaScript. References are observations, not vulnerabilities:
classification is informational unless the evidence suggests an exposure (e.g. a dev/staging or
internal hostname shipped to production, or publicly reachable API documentation)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from app.core.crypto import sha256_hex
from app.scanners.secrets.detector import mask_high_entropy

URL_RX = re.compile(r"""(?P<q>['"`])(?P<v>(?:https?:)?//[A-Za-z0-9.-]+(?::\d{2,5})?(?:/[^'"`\s<>]*)?)(?P=q)""")
PATH_RX = re.compile(r"""(?P<q>['"`])(?P<v>/(?:api|rest|graphql|gql|v[0-9]{1,2}|swagger|openapi|api-docs|oauth2?|auth|login|token|services?|internal|admin/api)(?:[/?.#][^'"`\s<>]*)?)(?P=q)""", re.I)
INTERNAL_HOST_RX = re.compile(
    r"(?i)(?:^|\.)(?:localhost|internal|intranet|corp|lan|local|private|priv|admin|backoffice|jenkins|jira|confluence|grafana|kibana|vault)(?:\.|$)"
    r"|\.(?:local|internal|lan|corp|home|invalid|localdomain)$"
)
DEV_HOST_RX = re.compile(r"(?i)(?:^|[.-])(?:dev|develop|development|stage|staging|stg|qa|uat|test|sandbox|preprod|pre-prod)(?:[.-]|\d|$)")
IP_HOST_RX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
VERSION_RX = re.compile(r"/v(\d{1,2})(?:/|$)", re.I)
DOC_HINT_RX = re.compile(r"(?i)/(?:swagger(?:-ui)?(?:\.html|/|\.json)?|openapi(?:\.json|\.ya?ml)?|api-docs|v[23]/api-docs|redoc)(?:$|[/?#])")
AUTH_HINT_RX = re.compile(r"(?i)/(?:oauth2?|auth|login|signin|token|session|sso|saml|oidc)(?:$|[/?#])")
STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".woff", ".woff2", ".ttf", ".ico", ".mp4", ".js.map")
SKIP_HOSTS = ("w3.org", "schema.org", "googleapis.com/css", "fonts.gstatic.com", "xmlns", "reactjs.org", "mozilla.org")


@dataclass
class EndpointRef:
    value: str
    endpoint_type: str
    host: str | None
    in_scope_host: bool
    line_number: int | None
    context: str
    classification: str
    confidence: float
    fingerprint: str
    notes: str = ""


def _type_for(value: str, host: str | None, host_in_scope: bool = False) -> tuple[str, str, float, str]:
    """Return (endpoint_type, classification, confidence, note)."""
    path = urlsplit(value).path if "//" in value else value.split("?")[0]
    if host_in_scope:
        host = None  # the authorized site itself is never an "internal" or "non-production" reference
    if host and (INTERNAL_HOST_RX.search(host) or IP_HOST_RX.match(host)):
        return "internal_host", "unverified_indicator", 0.6, "Internal-looking hostname referenced from public code"
    sub = ".".join(host.split(".")[:-2]) if host else ""
    if sub and DEV_HOST_RX.search(sub):
        return "dev_or_staging", "unverified_indicator", 0.55, "Development or staging environment referenced from public code"
    if DOC_HINT_RX.search(path):
        return "api_documentation", "informational", 0.6, "API documentation reference"
    if re.search(r"(?i)/graphql|/gql(?:$|[/?])", path):
        return "graphql", "informational", 0.7, "GraphQL endpoint reference"
    if AUTH_HINT_RX.search(path):
        return "auth", "informational", 0.6, "Authentication endpoint reference"
    if re.search(r"(?i)/(?:api|rest)(?:/|$)", path) or VERSION_RX.search(path):
        return "rest", "informational", 0.65, "REST API reference"
    if host and re.match(r"(?i)^api[.-]", host):
        return "api_base", "informational", 0.6, "API base URL"
    return "", "", 0.0, ""


def extract_endpoints(text: str, source_url: str, in_scope, max_refs: int = 300) -> list[EndpointRef]:
    """`in_scope(host) -> bool` marks references to hosts inside the authorized scope."""
    out: dict[str, EndpointRef] = {}
    line_starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

    def line_of(pos: int) -> int:
        import bisect
        return bisect.bisect_right(line_starts, pos)

    def add(raw: str, pos: int) -> None:
        if len(out) >= max_refs:
            return
        v = raw.strip()
        if v.startswith("//"):
            v = "https:" + v
        if any(s in v for s in SKIP_HOSTS) or v.lower().endswith(STATIC_EXT):
            return
        host = urlsplit(v).hostname if "://" in v else None
        host_ok = host is None or bool(in_scope(host))
        etype, cls, conf, note = _type_for(v, host, host is not None and host_ok)
        if not etype:
            return
        if "{" in v or "${" in v:
            conf = round(conf - 0.1, 2)  # template string; real value unknown
        key = sha256_hex(f"{etype}|{v.split('?')[0]}")
        if key in out:
            return
        a, b = max(0, pos - 50), min(len(text), pos + len(raw) + 50)
        ctx = mask_high_entropy(text[a:b].replace("\n", " "))
        out[key] = EndpointRef(
            value=v[:2000], endpoint_type=etype, host=host,
            in_scope_host=host_ok,
            line_number=line_of(pos), context=ctx[:220], classification=cls, confidence=conf,
            fingerprint=key, notes=note,
        )

    for m in URL_RX.finditer(text):
        add(m.group("v"), m.start("v"))
    for m in PATH_RX.finditer(text):
        add(m.group("v"), m.start("v"))
    return list(out.values())


def absolute(base: str, ref: str) -> str:
    return urljoin(base, ref)
