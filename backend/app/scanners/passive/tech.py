"""Technology fingerprints from headers and HTML (passive, from content already fetched)."""
import re

HTML_SIGS = [
    ("WordPress", r"/wp-content/|/wp-includes/|<meta name=\"generator\" content=\"WordPress"),
    ("Drupal", r"Drupal\.settings|/sites/default/files/|data-drupal-"),
    ("Joomla", r"/media/jui/|<meta name=\"generator\" content=\"Joomla"),
    ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
    ("Wix", r"static\.wixstatic\.com|wix-bolt"),
    ("Squarespace", r"static1\.squarespace\.com"),
    ("Magento", r"Mage\.Cookies|/static/version\d+/frontend/"),
    ("Next.js", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", r"__NUXT__|/_nuxt/"),
    ("Gatsby", r"___gatsby"),
    ("React", r"data-reactroot|react(?:\.production)?\.min\.js|__REACT_DEVTOOLS"),
    ("Vue.js", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js"),
    ("Angular", r"ng-version=|<app-root"),
    ("jQuery", r"jquery[.-](?:\d|min)"),
    ("Bootstrap", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("Tailwind CSS", r"tailwind"),
    ("Google Tag Manager", r"googletagmanager\.com/gtm\.js"),
    ("Google Analytics", r"google-analytics\.com/|gtag\("),
    ("Cloudflare", r"cdnjs\.cloudflare\.com|/cdn-cgi/"),
    ("reCAPTCHA", r"google\.com/recaptcha"),
    ("Stripe.js", r"js\.stripe\.com"),
    ("Hotjar", r"static\.hotjar\.com"),
    ("Intercom", r"widget\.intercom\.io"),
]
HEADER_SIGS = [
    ("server", r"(?i)nginx", "nginx"), ("server", r"(?i)apache", "Apache"), ("server", r"(?i)cloudflare", "Cloudflare"),
    ("server", r"(?i)microsoft-iis", "IIS"), ("server", r"(?i)litespeed", "LiteSpeed"), ("server", r"(?i)caddy", "Caddy"),
    ("server", r"(?i)gws|gfe", "Google Frontend"), ("server", r"(?i)AmazonS3", "Amazon S3"),
    ("x-powered-by", r"(?i)php", "PHP"), ("x-powered-by", r"(?i)express", "Express"), ("x-powered-by", r"(?i)asp\.net", "ASP.NET"),
    ("x-powered-by", r"(?i)next\.js", "Next.js"), ("via", r"(?i)varnish", "Varnish"), ("x-cache", r"(?i)cloudfront", "Amazon CloudFront"),
    ("cf-ray", r".", "Cloudflare"), ("x-vercel-id", r".", "Vercel"), ("x-amz-cf-id", r".", "Amazon CloudFront"),
    ("x-served-by", r"(?i)cache-", "Fastly"), ("x-shopify-stage", r".", "Shopify"),
]


def detect(headers: dict[str, str], html: str) -> list[str]:
    found: list[str] = []
    for name, rx, label in HEADER_SIGS:
        v = headers.get(name)
        if v and re.search(rx, v) and label not in found:
            found.append(label)
    sample = html[:400000]
    for label, rx in HTML_SIGS:
        if label not in found and re.search(rx, sample, re.I):
            found.append(label)
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{2,80})', sample, re.I)
    if m and not any(m.group(1).lower().startswith(f.lower()) for f in found):
        found.append(m.group(1).strip())
    return found
