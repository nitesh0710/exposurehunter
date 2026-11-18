import re

from app.core.crypto import fingerprint, redact
from app.scanners.api_discovery.extract import extract_endpoints
from app.scanners.headers import checks
from app.scanners.secrets.detector import compile_rules, scan_text, shannon_entropy
from app.services.findings import normalize
from tests.synthetic import CONFIG_JS, SECRETS


# ------------------------------------------------------------------ secrets
def test_secret_detection_and_redaction():
    matches = {m.rule_id: m for m in scan_text(CONFIG_JS, "https://shop.synthetic.test/assets/config.js")}
    for rid in ("aws-access-key-id", "aws-secret-access-key", "github-token", "db-connection-string", "jwt", "stripe-publishable-key"):
        assert rid in matches, rid
    aws = matches["aws-access-key-id"]
    assert re.fullmatch(r"AKIA\*{16}", aws.redacted)
    assert aws.line_number == 7
    assert matches["stripe-publishable-key"].publishable
    for m in matches.values():
        blob = m.redacted + m.redacted_context + m.fingerprint
        for raw in SECRETS.values():
            assert raw not in blob, f"{m.rule_id} leaked a raw value"


def test_placeholders_ignored():
    rules = compile_rules()
    assert scan_text('apiKey: "your_api_key_here"; password = "changeme123"', "x.js", rules) == []


def test_entropy_threshold():
    low = 'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"'
    assert scan_text(low, "x.js") == []
    assert shannon_entropy("aaaa") == 0


def test_fingerprint_is_keyed_and_stable(monkeypatch):
    v = SECRETS["github"]
    a = fingerprint(v, "secret")
    assert a == fingerprint(v, "secret") and len(a) == 64 and v not in a
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "secret_key", "another-secret-key-" + "y" * 40)
    assert fingerprint(v, "secret") != a


def test_redact_never_reveals_more_than_a_quarter():
    assert redact("abcd") == "a********" and redact("ab") == "********"
    r = redact("AKIA1234567890ABCDEF")
    assert r.startswith("AKIA") and r.count("*") == 16


# ------------------------------------------------------------------ API discovery
def test_api_discovery_classification():
    refs = {r.value: r for r in extract_endpoints(CONFIG_JS, "https://shop.synthetic.test/assets/config.js",
                                                  lambda h: h == "shop.synthetic.test")}
    assert refs["/graphql"].endpoint_type == "graphql"
    assert refs["https://staging-api.synthetic.test/api/v1/orders"].endpoint_type == "dev_or_staging"
    assert refs["http://admin.internal.corp/api/users"].endpoint_type == "internal_host"
    assert refs["https://api.synthetic.test/v2/"].endpoint_type in ("api_base", "rest")
    assert refs["/api/v1/products"].classification == "informational"
    assert not refs["http://admin.internal.corp/api/users"].in_scope_host
    in_scope = extract_endpoints('fetch("https://shop.synthetic.test/api/v1/x")', "u", lambda h: h == "shop.synthetic.test")
    assert in_scope[0].endpoint_type == "rest"  # the authorized site itself is never "internal"


def test_api_findings_never_critical():
    assert normalize("api", "critical", 0.99, "potential_exposure")[0] == "high"
    assert normalize("headers", "critical", 0.99, "confirmed_misconfiguration")[0] == "high"
    assert normalize("secret", "critical", 0.7, "potential_exposure")[0] == "high"  # critical needs >= 0.8
    sev, cls = normalize("secret", "high", 0.4, "potential_exposure")
    assert sev == "medium" and cls == "unverified_indicator"
    assert normalize("information", "low", 1.0, "informational")[0] == "informational"


# ------------------------------------------------------------------ header / cookie / transport checks
def test_header_checks():
    ids = {f.check_id for f in checks.check_security_headers("https://x", {}, is_html=True, is_https=True)}
    assert {"missing-csp", "missing-hsts", "missing-xcto", "missing-referrer-policy", "missing-permissions-policy",
            "missing-frame-protection"} <= ids
    good = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'", "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "camera=()"}
    assert checks.check_security_headers("https://x", good, True, True) == []
    weak = checks.check_security_headers("https://x", {**good, "strict-transport-security": "max-age=60"}, True, True)
    assert [f.check_id for f in weak] == ["weak-hsts"]


def test_cookie_checks():
    out = checks.check_cookies("https://x", [("set-cookie", "sessionid=abc; Path=/")], is_https=True)
    assert out and out[0].severity == "medium" and "<value redacted>" in out[0].evidence and "abc" not in out[0].evidence
    assert checks.check_cookies("https://x", [("set-cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")], True) == []


def test_https_redirect_check():
    assert checks.check_https_redirect("http://x/", 301, [(301, "https://x/")], True, None) == []
    assert checks.check_https_redirect("http://x/", 200, [], True, None)[0].check_id == "no-https-redirect"
    assert checks.check_https_redirect("http://x/", 200, [], False, None)[0].check_id == "no-https"
    assert checks.check_https_redirect("http://x/", None, [], True, "closed") == []


def test_robots_and_sitemap_are_informational():
    out = checks.informational_file_findings({"status": 200, "disallow": ["/a"]}, {"status": 200, "url_count": 3, "url": "u"},
                                             {"status": 200, "contact": ["mailto:s@x"], "url": "u"}, "https://x")
    assert {f.check_id: f.severity for f in out} == {"robots-txt": "informational", "sitemap-xml": "informational",
                                                     "security-txt": "informational"}


def test_body_indicators():
    out = checks.check_body_indicators("u", "<html><title>Index of /backup</title>", "text/html")
    assert out[0].check_id == "directory-listing"
    out = checks.check_body_indicators("u", "Traceback (most recent call last): File x", "text/html")
    assert out[0].check_id == "debug-output" and out[0].classification == "potential_exposure"
