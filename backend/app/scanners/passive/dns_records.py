"""Public DNS records via the system resolver (passive; no zone transfers or brute forcing)."""
import dns.exception
import dns.resolver

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"]


def lookup(domain: str, timeout: float = 4.0) -> dict:
    r = dns.resolver.Resolver()
    r.lifetime = timeout
    out: dict = {"records": {}, "errors": {}}
    for rtype in RECORD_TYPES:
        try:
            ans = r.resolve(domain, rtype)
            out["records"][rtype] = sorted({a.to_text() for a in ans})[:30]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            out["records"][rtype] = []
        except (dns.exception.DNSException, Exception) as e:  # noqa: BLE001
            out["errors"][rtype] = type(e).__name__
    try:
        dm = r.resolve(f"_dmarc.{domain}", "TXT")
        out["records"]["DMARC"] = [a.to_text() for a in dm]
    except Exception:  # noqa: BLE001
        out["records"]["DMARC"] = []
    txt = " ".join(out["records"].get("TXT", []))
    out["spf"] = next((t for t in out["records"].get("TXT", []) if "v=spf1" in t), None)
    out["has_dmarc"] = any("v=DMARC1" in t for t in out["records"]["DMARC"])
    out["verification_tokens"] = [t[:60] for t in out["records"].get("TXT", []) if "verification" in t.lower()][:10] if txt else []
    return out
