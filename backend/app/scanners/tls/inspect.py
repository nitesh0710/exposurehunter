"""Safe TLS handshake inspection: read the certificate and which protocol versions are accepted.
Only completes handshakes; sends no application data. Connects only to validated public IPs."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.config import get_settings
from app.scanners.headers.checks import FindingDraft
from app.scanners.safe_http import BlockedDestination, resolve_public

LEGACY = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]


def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _name(n: x509.Name, oid) -> str | None:
    v = n.get_attributes_for_oid(oid)
    return v[0].value if v else None


def inspect_tls(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    out: dict = {"host": host, "port": port, "checked_at": datetime.now(timezone.utc).isoformat()}
    try:
        ip = resolve_public(host, port)[0]
    except BlockedDestination as e:
        return {**out, "error": str(e), "blocked": True}
    out["ip"] = ip

    # 1) Normal handshake with verification (system/certifi + optional extra CA) to read the cert.
    ctx = ssl.create_default_context()
    extra = get_settings().scanner_ca_bundle
    if extra:
        ctx.load_verify_locations(cafile=extra)
    verify_error = None
    der = None
    try:
        with _connect(ip, port, timeout) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            out["protocol"] = tls.version()
            out["cipher"] = tls.cipher()[0] if tls.cipher() else None
    except ssl.SSLCertVerificationError as e:
        verify_error = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        return {**out, "error": f"TLS handshake failed: {e}"}

    if der is None:  # read the certificate anyway (no verification) to report what is wrong
        nctx = ssl.create_default_context()
        nctx.check_hostname = False
        nctx.verify_mode = ssl.CERT_NONE
        try:
            with _connect(ip, port, timeout) as sock, nctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                out["protocol"] = tls.version()
                out["cipher"] = tls.cipher()[0] if tls.cipher() else None
        except (OSError, ssl.SSLError) as e:
            return {**out, "error": f"TLS handshake failed: {e}", "verify_error": verify_error}
    out["verify_error"] = verify_error

    cert = x509.load_der_x509_certificate(der)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    now = datetime.now(timezone.utc)
    out["certificate"] = {
        "subject_cn": _name(cert.subject, NameOID.COMMON_NAME),
        "issuer_cn": _name(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _name(cert.issuer, NameOID.ORGANIZATION_NAME),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days,
        "expired": not_after < now,
        "self_signed": cert.issuer == cert.subject,
        "san": san[:50],
        "serial": format(cert.serial_number, "x"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "key_type": type(cert.public_key()).__name__.replace("_", ""),
        "key_size": getattr(cert.public_key(), "key_size", None),
    }

    # 2) Legacy protocol acceptance (handshake only).
    legacy = {}
    for label, ver in LEGACY:
        lctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        lctx.check_hostname = False
        lctx.verify_mode = ssl.CERT_NONE
        try:
            lctx.minimum_version = ver
            lctx.maximum_version = ver
            lctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            legacy[label] = "untestable"
            continue
        try:
            with _connect(ip, port, timeout) as sock, lctx.wrap_socket(sock, server_hostname=host) as tls:
                legacy[label] = "accepted" if tls.version() == label else "rejected"
        except ssl.SSLError as e:
            legacy[label] = "untestable" if "no protocols available" in str(e).lower() else "rejected"
        except OSError:
            legacy[label] = "rejected"
    out["legacy_protocols"] = legacy
    return out


def tls_findings(info: dict) -> list[FindingDraft]:
    url = f"https://{info['host']}"
    if info.get("error"):
        return []
    out = []
    cert = info.get("certificate", {})
    refs = ["https://ssl-config.mozilla.org/", "https://www.rfc-editor.org/rfc/rfc8996"]
    if cert.get("expired"):
        out.append(FindingDraft(
            "tls-cert-expired", "tls", "TLS certificate has expired",
            f"The certificate expired on {cert.get('not_after')}.", "high", 0.98, "confirmed_misconfiguration",
            "Browsers show security warnings; users may be trained to click through them, enabling interception.",
            "Renew the certificate and automate renewal (e.g. ACME/Let's Encrypt).",
            evidence=f"notAfter={cert.get('not_after')}, issuer={cert.get('issuer_cn')}", affected_url=url, references=refs))
    elif cert.get("days_remaining") is not None and cert["days_remaining"] < 14:
        out.append(FindingDraft(
            "tls-cert-expiring", "tls", "TLS certificate expires soon",
            f"The certificate expires in {cert['days_remaining']} days.", "low", 0.95, "confirmed_misconfiguration",
            "If renewal fails the site becomes unreachable without warnings.", "Renew now and automate renewal.",
            evidence=f"notAfter={cert.get('not_after')}", affected_url=url, references=refs))
    ve = info.get("verify_error")
    if ve and not cert.get("expired"):
        out.append(FindingDraft(
            "tls-cert-invalid", "tls", "TLS certificate does not validate",
            f"Certificate validation failed: {ve}.", "high", 0.85, "confirmed_misconfiguration",
            "Browsers warn users or refuse to connect; connections are open to interception.",
            "Install a certificate from a trusted CA that covers this hostname and serve the full chain.",
            evidence=f"verify error: {ve}; subject CN={cert.get('subject_cn')}; issuer={cert.get('issuer_cn')}",
            affected_url=url, references=refs))
    accepted = [k for k, v in (info.get("legacy_protocols") or {}).items() if v == "accepted"]
    if accepted:
        out.append(FindingDraft(
            "tls-legacy-protocols", "tls", "Deprecated TLS versions accepted",
            f"The server completes handshakes using {', '.join(accepted)}, deprecated by RFC 8996.", "medium", 0.95,
            "confirmed_misconfiguration",
            "Legacy protocols have known weaknesses and fail many compliance standards (PCI DSS).",
            "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.",
            evidence=f"Handshake succeeded with: {', '.join(accepted)}", affected_url=url, references=refs))
    if cert.get("key_type", "").startswith("RSA") and (cert.get("key_size") or 4096) < 2048:
        out.append(FindingDraft(
            "tls-weak-key", "tls", "Weak certificate key size", f"RSA key is {cert['key_size']} bits.", "medium", 0.95,
            "confirmed_misconfiguration", "Short keys can be broken with modern hardware.", "Reissue with RSA 2048+ or ECDSA P-256.",
            evidence=f"key_size={cert['key_size']}", affected_url=url, references=refs))
    if (cert.get("signature_algorithm") or "").lower().startswith(("md5", "sha1")):
        out.append(FindingDraft(
            "tls-weak-signature", "tls", "Weak certificate signature algorithm",
            f"Signed with {cert['signature_algorithm']}.", "medium", 0.95, "confirmed_misconfiguration",
            "Collisions against MD5/SHA-1 are practical.", "Reissue the certificate with a SHA-256 signature.",
            evidence=f"signature_algorithm={cert['signature_algorithm']}", affected_url=url, references=refs))
    return out
