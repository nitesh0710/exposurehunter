"""SSRF-safe HTTP client for the scanner.

Guarantees:
* Only http/https, only ports in SCANNER_ALLOWED_PORTS.
* Only hosts inside the assessment's ScopeGuard (checked for the first URL and every redirect).
* DNS is resolved at connect time and every address must be public (no loopback, private,
  link-local, CGNAT, multicast, reserved, or cloud metadata). The socket connects to the
  validated IP, so a second DNS answer cannot redirect it (DNS rebinding).
* No proxies from the environment, no cookies kept between requests, no auth headers ever.
* Response bodies are capped at SCANNER_MAX_RESPONSE_BYTES; timeouts on connect/read.
* Per-domain pacing so each authorized domain gets at most N requests per minute.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from app.core import ratelimit
from app.core.config import get_settings
from app.scanners.scope import ScopeGuard

log = logging.getLogger(__name__)

METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),  # AWS, GCP, Azure, OpenStack
    ipaddress.ip_address("169.254.170.2"),  # AWS ECS task metadata
    ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
    ipaddress.ip_address("fd00:ec2::254"),  # AWS IPv6 IMDS
}
# Headers the scanner is allowed to send. Anything else (Authorization, Cookie, API keys) is never sent.
ALLOWED_REQUEST_HEADERS = {"user-agent", "accept", "accept-language", "if-none-match", "if-modified-since"}


class BlockedDestination(Exception):
    """Raised when a request would leave the authorized scope or reach a non-public address."""


def is_public_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and ip.sixtofour:
        ip = ip.sixtofour
    if ip in METADATA_IPS:
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local
                                 or ip.is_private or ip.is_unspecified)


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve `host` and return its addresses, refusing if ANY address is non-public."""
    s = get_settings()
    try:
        ipaddress.ip_address(host)
        raise BlockedDestination("literal IP addresses are not scanned")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise BlockedDestination(f"DNS resolution failed for {host}: {e}") from e
    addrs = sorted({i[4][0] for i in infos})
    if not addrs:
        raise BlockedDestination(f"{host} has no addresses")
    if host.lower() in {h.lower() for h in s.scanner_private_allowlist} and not s.is_production:
        return addrs  # development/test sites only; refused in production by config validation
    bad = [a for a in addrs if not is_public_address(ipaddress.ip_address(a.split("%")[0]))]
    if bad:
        raise BlockedDestination(f"{host} resolves to non-public address(es): {', '.join(bad)}")
    return addrs


class SafeNetworkBackend(httpcore.SyncBackend):
    """Resolves and validates at connect time, then connects to the validated IP."""

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if port not in get_settings().scanner_allowed_ports:
            raise BlockedDestination(f"port {port} is not allowed")
        addrs = resolve_public(host, port)
        last: Exception | None = None
        for ip in addrs:
            try:
                return super().connect_tcp(ip, port, timeout=timeout, local_address=local_address,
                                           socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                last = e
        raise last or httpcore.ConnectError(f"could not connect to {host}")


def scanner_ssl_context(verify: bool = True):
    import ssl

    import certifi

    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ctx = ssl.create_default_context(cafile=certifi.where())
    extra = get_settings().scanner_ca_bundle
    if extra:
        ctx.load_verify_locations(cafile=extra)
    return ctx


class SafeTransport(httpx.HTTPTransport):
    def __init__(self, verify: bool = True):
        super().__init__(verify=scanner_ssl_context(verify), retries=0, trust_env=False)
        # httpx does not expose network_backend; rebuild the pool with ours (TLS SNI still uses the hostname).
        self._pool = httpcore.ConnectionPool(
            ssl_context=self._pool._ssl_context, max_connections=10, max_keepalive_connections=5,
            keepalive_expiry=5.0, http1=True, http2=False, retries=0, network_backend=SafeNetworkBackend(),
        )


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    header_list: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    redirects: list[tuple[int, str]] = field(default_factory=list)
    error: str | None = None
    blocked: bool = False
    elapsed_ms: int = 0
    not_modified: bool = False
    tls_verify_failed: str | None = None  # set when content was retrieved without certificate verification

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def text(self) -> str:
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class SafeFetcher:
    """One per assessment. Every request is checked against the guard and paced per domain."""

    def __init__(self, guard: ScopeGuard, rate_per_minute: dict[str, int] | None = None, verify_tls: bool = True):
        s = get_settings()
        self.guard = guard
        self.rate = rate_per_minute or {}
        self.max_bytes = s.scanner_max_response_bytes
        self.max_redirects = s.scanner_max_redirects
        self.request_count = 0
        self.sent_headers_log: list[dict[str, str]] = []  # for tests/audit: what we actually sent
        def make(verify: bool) -> httpx.Client:
            return httpx.Client(
                transport=SafeTransport(verify=verify),
                timeout=httpx.Timeout(s.scanner_timeout_seconds, connect=8.0),
                follow_redirects=False,
                trust_env=False,
                headers={"user-agent": s.scanner_user_agent, "accept": "*/*"},
            )

        self._client = make(verify_tls)
        # Used only to observe public content on hosts whose certificate fails validation; the failure
        # itself is reported as a TLS finding. Same SSRF protections (SafeNetworkBackend) apply.
        self._client_noverify = make(False)
        self.tls_failures: dict[str, str] = {}

    def close(self) -> None:
        self._client.close()
        self._client_noverify.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def check_url(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise BlockedDestination(f"scheme '{parts.scheme}' is not allowed")
        if parts.username or parts.password:
            raise BlockedDestination("URLs with embedded credentials are never requested")
        host = (parts.hostname or "").lower()
        if not self.guard.host_in_scope(host):
            raise BlockedDestination(f"{host or url} is outside the authorized scope")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in get_settings().scanner_allowed_ports:
            raise BlockedDestination(f"port {port} is not allowed")
        return host

    def fetch(self, url: str, method: str = "GET", extra_headers: dict[str, str] | None = None,
              max_bytes: int | None = None) -> FetchResult:
        method = method.upper()
        if method not in ("GET", "HEAD"):
            raise BlockedDestination("the scanner only performs GET and HEAD requests")
        headers = {k.lower(): v for k, v in (extra_headers or {}).items()}
        illegal = set(headers) - ALLOWED_REQUEST_HEADERS
        if illegal:
            raise BlockedDestination(f"refusing to send headers: {', '.join(sorted(illegal))}")
        limit = min(max_bytes or self.max_bytes, self.max_bytes)
        result = FetchResult(url=url, final_url=url)
        current = url
        started = time.monotonic()
        try:
            for _hop in range(self.max_redirects + 1):
                host = self.check_url(current)
                dom = self.guard.owning_domain(host) or host
                ratelimit.wait_for_slot(f"domain:{dom}", self.rate.get(dom, get_settings().scanner_default_requests_per_minute))
                client = self._client_noverify if host in self.tls_failures else self._client
                client.cookies.clear()
                req = client.build_request(method, current, headers=headers)
                self.sent_headers_log.append({k.lower(): v for k, v in req.headers.items()})
                self.request_count += 1
                try:
                    resp = client.send(req, stream=True)
                except httpx.ConnectError as e:
                    if "CERTIFICATE_VERIFY_FAILED" not in str(e) or client is self._client_noverify:
                        raise
                    self.tls_failures[host] = str(e).split("certificate verify failed:")[-1].split("(_ssl")[0].strip()
                    client = self._client_noverify
                    req = client.build_request(method, current, headers=headers)
                    self.request_count += 1
                    resp = client.send(req, stream=True)
                if host in self.tls_failures and current.startswith("https://"):
                    result.tls_verify_failed = self.tls_failures[host]
                try:
                    if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                        nxt = urljoin(current, resp.headers["location"])
                        result.redirects.append((resp.status_code, nxt))
                        try:
                            self.check_url(nxt)
                        except BlockedDestination as e:
                            # Record the out-of-scope redirect but do not follow it.
                            self._fill(result, resp, current, b"", False)
                            result.error = f"redirect not followed: {e}"
                            result.blocked = True
                            return result
                        current = nxt
                        continue
                    body, truncated = b"", False
                    if method == "GET" and resp.status_code != 304:
                        chunks, size = [], 0
                        for chunk in resp.iter_bytes():
                            size += len(chunk)
                            if size > limit:
                                chunks.append(chunk[: len(chunk) - (size - limit)])
                                truncated = True
                                break
                            chunks.append(chunk)
                        body = b"".join(chunks)
                    self._fill(result, resp, current, body, truncated)
                    result.not_modified = resp.status_code == 304
                    return result
                finally:
                    resp.close()
            result.error = "too many redirects"
        except BlockedDestination as e:
            result.error, result.blocked = str(e), True
        except httpx.HTTPError as e:
            cause = e.__context__ if isinstance(e.__context__, BlockedDestination) else None
            if cause:
                result.error, result.blocked = str(cause), True
            else:
                result.error = f"{type(e).__name__}: {e}"
        except TimeoutError as e:
            result.error = str(e)
        finally:
            result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result

    @staticmethod
    def _fill(result: FetchResult, resp: httpx.Response, url: str, body: bytes, truncated: bool) -> None:
        result.final_url = url
        result.status = resp.status_code
        result.header_list = [(k.lower(), v) for k, v in resp.headers.multi_items()]
        result.headers = {k.lower(): v for k, v in resp.headers.items()}
        result.body = body
        result.truncated = truncated
