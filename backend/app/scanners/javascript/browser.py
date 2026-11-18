"""Controlled headless-browser inspection (requires the browser_inspection method, which in turn
requires written owner authorization). Every browser request is intercepted: requests to hosts
outside the scope, or to hosts resolving to non-public addresses, are aborted. The browser keeps no
state between runs and never fills forms, clicks, or logs in.

Limitation: Chromium resolves DNS itself after our check, so DNS-rebinding protection here is
check-then-use rather than pinned as in SafeFetcher. That is why this method requires owner
authorization and is off by default."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.core.config import get_settings
from app.scanners.safe_http import BlockedDestination, resolve_public
from app.scanners.scope import ScopeGuard

log = logging.getLogger(__name__)


@dataclass
class BrowserResult:
    available: bool
    scripts: list[tuple[str, str]] = field(default_factory=list)  # (url, body)
    blocked_requests: list[str] = field(default_factory=list)
    screenshot_path: str | None = None
    error: str | None = None


def inspect(url: str, guard: ScopeGuard, screenshot_name: str, timeout_ms: int = 30000) -> BrowserResult:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return BrowserResult(available=False, error="Playwright is not installed in this worker image")
    s = get_settings()
    res = BrowserResult(available=True)
    resolved_ok: dict[str, bool] = {}

    def allowed(u: str) -> bool:
        p = urlsplit(u)
        if p.scheme in ("data", "blob", "about"):
            return True
        if p.scheme not in ("http", "https") or not guard.host_in_scope(p.hostname):
            return False
        port = p.port or (443 if p.scheme == "https" else 80)
        if port not in s.scanner_allowed_ports:
            return False
        if p.hostname not in resolved_ok:
            try:
                resolve_public(p.hostname, port)
                resolved_ok[p.hostname] = True
            except BlockedDestination:
                resolved_ok[p.hostname] = False
        return resolved_ok[p.hostname]

    try:
        with sync_playwright() as pw:
            exe = "/opt/pw-browsers/chromium" if os.path.exists("/opt/pw-browsers/chromium") else None
            browser = pw.chromium.launch(headless=True, executable_path=exe, args=["--no-sandbox", "--disable-dev-shm-usage", "--no-proxy-server"])
            ctx = browser.new_context(user_agent=s.scanner_user_agent, java_script_enabled=True, accept_downloads=False,
                                      ignore_https_errors=True, service_workers="block")  # cert problems are reported as TLS findings

            def route(r):
                if allowed(r.request.url):
                    r.continue_()
                else:
                    res.blocked_requests.append(r.request.url[:300])
                    r.abort()

            ctx.route("**/*", route)
            page = ctx.new_page()

            def on_response(resp):
                try:
                    if resp.request.resource_type == "script" and resp.ok and guard.host_in_scope(urlsplit(resp.url).hostname):
                        body = resp.body()
                        if len(body) <= s.scanner_max_response_bytes:
                            res.scripts.append((resp.url, body.decode("utf-8", errors="replace")))
                except Exception:  # noqa: BLE001
                    pass

            page.on("response", on_response)
            page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            os.makedirs(s.screenshots_dir, exist_ok=True)
            path = os.path.join(s.screenshots_dir, screenshot_name)
            page.screenshot(path=path, full_page=False)
            res.screenshot_path = path
            browser.close()
    except Exception as e:  # noqa: BLE001
        res.error = f"{type(e).__name__}: {str(e)[:300]}"
    return res
