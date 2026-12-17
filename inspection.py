"""Supplementary offline URL observations, separate from trained scores."""
from difflib import SequenceMatcher
from urllib.parse import unquote, urlsplit, parse_qsl
import re
import tldextract

suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
BRANDS = ("microsoft", "paypal", "google", "apple", "facebook", "amazon")


def inspect_link(result):
    host = result["host"].rstrip(".")
    parts = urlsplit(result['url'])
    domain = suffix(host)
    name = domain.domain
    notes = []
    if parts.scheme == 'http':
        notes.append('This link uses unencrypted HTTP.')
    if any(label.startswith('xn--') for label in host.split('.')):
        notes.append('Check the encoded international domain spelling against a trusted source.')
    if any(brand in domain.subdomain.split('.') and brand != name for brand in BRANDS):
        notes.append('A familiar brand appears before the registered domain. Check who owns the destination.')
    for brand in BRANDS:
        if name != brand and (brand in name or SequenceMatcher(None, name, brand).ratio() >= .82):
            notes.append(f'The domain resembles {brand}. Similar spelling alone does not establish ownership.')
    params = parse_qsl(parts.query, keep_blank_values=True)
    if any(v.lower().startswith(('http://','https://','//')) for _,v in params):
        notes.append('A query value contains another address. The final destination is unknown.')
    if re.search(r'\b(login|verify|password|payment|signin|reset)\b', unquote(parts.path).lower()):
        notes.append('The path mentions account access or payment. Confirm the site before entering details.')
    return dict(domain=domain.top_domain_under_public_suffix or host, notes=notes,
                scheme=parts.scheme.upper(), depth=sum(bool(p) for p in parts.path.split('/')),
                parameters=len(params))
