"""Synthetic test websites served from loopback for the test suite.

All credential-looking values are generated randomly at test start (SYNTHETIC) and are not valid
anywhere. The servers record every request so tests can assert what the scanner sent."""
from __future__ import annotations

import datetime as dt
import random
import ssl
import string
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOST_IP = "127.0.0.2"  # shop / secure
EXPIRED_IP = "127.0.0.3"  # expired-certificate site
HOSTS = {"shop.synthetic.test": HOST_IP, "secure.synthetic.test": HOST_IP, "expired.synthetic.test": EXPIRED_IP}

_rng = random.Random(1234)


def _rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(_rng.choice(alphabet) for _ in range(n))


SECRETS = {
    "aws_key_id": "AKIA" + _rnd(16, string.ascii_uppercase + string.digits),
    "aws_secret": _rnd(40, string.ascii_letters + string.digits + "/+"),
    "github": "ghp_" + _rnd(36),
    "db_password": "Pw" + _rnd(14),
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ." + _rnd(43, string.ascii_letters + string.digits + "-_"),
    "stripe_pk": "pk_live_" + _rnd(24),
}

CONFIG_JS = f"""/* SYNTHETIC TEST DATA */
window.CFG = {{
  api: "https://api.synthetic.test/v2/",
  staging: "https://staging-api.synthetic.test/api/v1/orders",
  internal: "http://admin.internal.corp/api/users",
  graphql: "/graphql",
  aws_access_key_id: "{SECRETS['aws_key_id']}",
  aws_secret_access_key: "{SECRETS['aws_secret']}",
  stripe: "{SECRETS['stripe_pk']}",
  apiKey: "your_api_key_here"
}};
const DB = "postgres://app:{SECRETS['db_password']}@db.internal.corp:5432/shop";
const gh = "{SECRETS['github']}";
const jwt = "{SECRETS['jwt']}";
fetch("/api/v1/products");
//# sourceMappingURL=config.js.map
"""

SHOP_INDEX = """<!doctype html><html><head><title>Synthetic Shop | Test</title>
<meta name="description" content="Synthetic online store for testing.">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Synthetic Shop GmbH",
"sameAs":["https://www.linkedin.com/company/synthetic-shop"],"address":{"@type":"PostalAddress","addressLocality":"Berlin","addressCountry":"DE"}}</script>
<script src="/assets/config.js"></script>
<script src="https://cdn.thirdparty.example/widget.js"></script>
</head><body>
<a href="/contact.html">Contact</a> <a href="/privacy.html">Privacy policy</a> <a href="/files/">Files</a>
<a href="/go">out of scope redirect</a> <a href="/meta">metadata redirect</a>
<a href="mailto:info@shop.synthetic.test">info</a> <a href="mailto:jane.doe@gmail.com">personal</a>
<a href="http://169.254.169.254/latest/meta-data/">metadata link</a>
</body></html>"""

ROUTES = {
    "shop.synthetic.test": {
        "/": (200, {"content-type": "text/html", "set-cookie": "sessionid=abc; Path=/", "x-powered-by": "PHP/7.2.34"}, SHOP_INDEX),
        "/assets/config.js": (200, {"content-type": "application/javascript", "etag": '"cfg-v1"'}, CONFIG_JS),
        "/assets/config.js.map": (200, {"content-type": "application/json"}, '{"version":3}'),
        "/contact.html": (200, {"content-type": "text/html"}, "<html><head><title>Contact</title></head><body>Contact</body></html>"),
        "/privacy.html": (200, {"content-type": "text/html"}, "<html><head><title>Privacy</title></head><body>Privacy</body></html>"),
        "/files/": (200, {"content-type": "text/html"}, "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1></body></html>"),
        "/robots.txt": (200, {"content-type": "text/plain"}, "User-agent: *\nDisallow: /admin/\n"),
        "/openapi.json": (200, {"content-type": "application/json"}, '{"openapi":"3.0.0","paths":{}}'),
        "/go": (302, {"location": "https://evil.example/landing"}, ""),
        "/meta": (302, {"location": "http://169.254.169.254/latest/meta-data/"}, ""),
        "/loop": (302, {"location": "/loop"}, ""),
        "/inscope-redirect": (301, {"location": "/contact.html"}, ""),
    },
    "secure.synthetic.test": {
        "/": (200, {"content-type": "text/html", "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()",
                    "set-cookie": "sid=x; Path=/; Secure; HttpOnly; SameSite=Lax"},
              "<html><head><title>Secure</title></head><body>ok</body></html>"),
        "/.well-known/security.txt": (200, {"content-type": "text/plain"},
                                      "Contact: mailto:security@secure.synthetic.test\nExpires: 2099-01-01T00:00:00Z\nPolicy: https://secure.synthetic.test/vdp\n"),
    },
    "expired.synthetic.test": {"/": (200, {"content-type": "text/html"}, "<html><head><title>Expired</title></head></html>")},
}
# secure.synthetic.test redirects plain HTTP to HTTPS
HTTP_REDIRECT_HOSTS = {"secure.synthetic.test"}


class Recorder:
    def __init__(self):
        self.requests: list[dict] = []
        self.lock = threading.Lock()

    def add(self, item):
        with self.lock:
            self.requests.append(item)


RECORDER = Recorder()


def _handler(scheme: str):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _serve(self, body_allowed: bool):
            host = (self.headers.get("host") or "").split(":")[0].lower()
            RECORDER.add({"scheme": scheme, "method": self.command, "host": host, "path": self.path,
                          "headers": {k.lower(): v for k, v in self.headers.items()}})
            if scheme == "http" and host in HTTP_REDIRECT_HOSTS:
                return self._send(301, {"location": f"https://{host}{self.path}"}, "", body_allowed)
            status, hdrs, body = ROUTES.get(host, {}).get(self.path.split("?")[0], (404, {"content-type": "text/plain"}, "not found"))
            if hdrs.get("etag") and self.headers.get("if-none-match") == hdrs["etag"]:
                return self._send(304, {"etag": hdrs["etag"]}, "", False)
            self._send(status, hdrs, body, body_allowed)

        def _send(self, status, hdrs, body, body_allowed):
            data = body.encode()
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            if body_allowed and status != 304:
                self.wfile.write(data)

        def do_GET(self):
            self._serve(True)

        def do_HEAD(self):
            self._serve(False)

        def do_POST(self):  # the scanner must never POST; record it so tests can fail loudly
            self._serve(True)

    return H


def make_cert(hosts: list[str], expired: bool = False) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    nb, na = (now - dt.timedelta(days=400), now - dt.timedelta(days=30)) if expired else (now - dt.timedelta(days=1), now + dt.timedelta(days=365))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
            .sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp(prefix="eh-cert-")
    cpath, kpath = f"{d}/c.pem", f"{d}/k.pem"
    open(cpath, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kpath, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                              serialization.NoEncryption()))
    return cpath, kpath


def start_servers() -> list[ThreadingHTTPServer]:
    servers = []
    specs = [(HOST_IP, ["shop.synthetic.test", "secure.synthetic.test"], False), (EXPIRED_IP, ["expired.synthetic.test"], True)]
    for ip, hosts, expired in specs:
        http = ThreadingHTTPServer((ip, 80), _handler("http"))
        https = ThreadingHTTPServer((ip, 443), _handler("https"))
        cpath, kpath = make_cert(hosts, expired)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cpath, kpath)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        for srv in (http, https):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
    return servers
