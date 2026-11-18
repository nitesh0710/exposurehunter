"""Authorization scope: domain normalization and the checks every scan must pass."""
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date

from app.models import AuthorizationBasis, AuthorizationStatus, AuthorizedDomain, Method

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
BROWSER_BASES = {AuthorizationBasis.owner_written_authorization, AuthorizationBasis.own_asset}


class ScopeError(ValueError):
    pass


def normalize_domain(raw: str) -> str:
    """Turn user input ('https://Shop.Example.com/path') into 'shop.example.com'. Rejects IPs."""
    d = raw.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in d:
        raise ScopeError("Domains must not contain credentials")
    if d.startswith("["):
        raise ScopeError("IP addresses are not accepted; add a domain name")
    d = d.split(":", 1)[0].rstrip(".")
    if d.startswith("*."):
        raise ScopeError("Use 'include subdomains' instead of wildcards")
    try:
        ipaddress.ip_address(d)
        raise ScopeError("IP addresses are not accepted; add a domain name")
    except ValueError as e:
        if isinstance(e, ScopeError):
            raise
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ScopeError(f"Invalid domain: {raw}") from e
    labels = d.split(".")
    if len(labels) < 2 or len(d) > 253 or not all(_LABEL.match(lbl) for lbl in labels) or labels[-1].isdigit():
        raise ScopeError(f"Invalid domain: {raw}")
    return d


def scope_problems(d: AuthorizedDomain, method: str, today: date | None = None) -> list[str]:
    """Return reasons this domain may NOT be processed with `method`. Empty list = allowed."""
    today = today or date.today()
    problems = []
    if d.authorization_status != AuthorizationStatus.authorized:
        problems.append(f"authorization status is '{d.authorization_status.value}', not 'authorized'")
    if not d.authorization_date:
        problems.append("no authorization date recorded")
    elif d.authorization_date > today:
        problems.append("authorization date is in the future")
    if not d.expiration_date:
        problems.append("no expiration date recorded")
    elif d.expiration_date < today:
        problems.append(f"authorization expired on {d.expiration_date.isoformat()}")
    if not (d.authorization_reference or "").strip():
        problems.append("no authorization reference (contract, program URL or ticket) recorded")
    if method not in (d.permitted_methods or []):
        problems.append(f"method '{method}' is not permitted for this domain")
    if method == Method.browser_inspection.value and d.authorization_basis not in BROWSER_BASES:
        problems.append("browser inspection requires written owner authorization or an own asset")
    return problems


@dataclass
class ScopeGuard:
    """Decides whether a host may be contacted during one assessment."""

    domains: dict[str, bool] = field(default_factory=dict)  # domain -> include_subdomains

    @classmethod
    def for_domains(cls, items: list[AuthorizedDomain]) -> "ScopeGuard":
        return cls({d.domain: d.include_subdomains for d in items})

    def host_in_scope(self, host: str | None) -> bool:
        if not host:
            return False
        h = host.lower().rstrip(".")
        for dom, subs in self.domains.items():
            if h == dom or (subs and h.endswith("." + dom)):
                return True
        return False

    def owning_domain(self, host: str) -> str | None:
        h = host.lower().rstrip(".")
        for dom, subs in self.domains.items():
            if h == dom or (subs and h.endswith("." + dom)):
                return dom
        return None
