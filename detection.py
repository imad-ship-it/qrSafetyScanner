import re

from ada_url import HostType, URL


UNSUPPORTED_URL = "This code does not contain a supported HTTP or HTTPS URL."
AUTHORITY = re.compile(r"https?://([^/?#]+)", re.IGNORECASE | re.ASCII)
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def assess(url):
    # Require an explicit authority even when a browser could repair the input.
    authority = AUTHORITY.match(url)
    if not authority or re.search(r"[\s\x00-\x1f\x7f\\]", url):
        raise ValueError(UNSUPPORTED_URL)
    try:
        parts = URL(url)
    except (ValueError, UnicodeError):
        raise ValueError(UNSUPPORTED_URL) from None

    host = parts.hostname
    ip_host = parts.host_type in {HostType.IPV4, HostType.IPV6}
    dns_name = host.removesuffix(".")
    labels = dns_name.split(".")
    if not ip_host and (len(dns_name) > 253 or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)):
        raise ValueError(UNSUPPORTED_URL)

    checks = [
        (ip_host, 2, "The address uses a numeric IP host."),
        ("@" in authority.group(1), 3, "The URL uses an @ separator before the destination host."),
        (len(url) > 200, 1, "The URL is longer than 200 characters."),
        (any(label.startswith("xn--") for label in labels), 1, "The host uses an internationalized domain name."),
        (not ip_host and len(labels) >= 5, 1, "The host contains at least five domain labels."),
        (bool(parts.port), 1, "The URL specifies an unusual port."),
        (len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 4, 1, "Several characters are hidden by percent encoding."),
        (dns_name.removeprefix("www.") in {"t.co", "bit.ly", "tinyurl.com", "is.gd"}, 2, "A URL shortener conceals the final destination."),
    ]
    score = sum(weight for active, weight, _ in checks if active)
    verdict = "Dangerous" if score >= 4 else "Suspicious" if score >= 2 else "Safe"
    return dict(url=url, host=host, verdict=verdict,
                reasons=[reason for active, _, reason in checks if active])
