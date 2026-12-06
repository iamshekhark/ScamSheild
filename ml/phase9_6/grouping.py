"""
ScamShield Phase 9.6 — PSL + Multi-Tenant PaaS Grouping & Canonicalization.
Produces 4 distinct identifiers per URL:
1. registrable_domain (PSL eTLD+1)
2. hosting_provider (known PaaS suffix or 'independent_domain')
3. tenant_identifier (tenant.provider for PaaS, else registrable_domain)
4. evaluation_group_id (tenant_identifier for PaaS, else registrable_domain)
"""

import os
import re
import sys
from typing import Dict, Tuple
from urllib.parse import urlparse, urlunparse

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(ML_ROOT, "training") not in sys.path:
    sys.path.insert(0, os.path.join(ML_ROOT, "training"))

from prepare_datasets import PUBLIC_SUFFIXES, extract_registrable_domain  # noqa: E402

PUBLIC_SUFFIXES.update({
    "gov.in", "nic.in", "ac.in", "edu.in", "res.in", "org.in", "co.in",
    "gov.uk", "ac.uk", "co.uk", "org.uk", "gov.au", "edu.au", "com.au",
    "gc.ca", "gov.sg", "edu.sg", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "gov.br", "co.za", "gov.za", "edu.cn", "gov.cn",
})

KNOWN_PAAS_PROVIDERS = (
    "vercel.app", "framer.website", "netlify.app", "pages.dev", "github.io",
    "web.app", "firebaseapp.com", "workers.dev", "blogspot.com", "000webhostapp.com",
    "webflow.io", "wixsite.com", "herokuapp.com", "gitlab.io", "azurewebsites.net",
)

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def canonicalize_and_group(raw_url: str) -> Dict[str, str]:
    s = str(raw_url or "").strip()
    if not s:
        return {
            "canonical_url": "",
            "hostname": "",
            "registrable_domain": "unknown_domain",
            "hosting_provider": "unknown",
            "tenant_identifier": "unknown_domain",
            "evaluation_group_id": "unknown_domain",
            "near_dup_key": "",
        }

    if s.startswith("http://ftp://") or s.startswith("https://ftp://"):
        s = s.split("://", 1)[1]
    if "://" not in s:
        s = "https://" + s

    try:
        parsed = urlparse(s)
        scheme = (parsed.scheme or "https").lower()
        host = (parsed.hostname or "").lower().strip(".")
    except Exception:
        host = ""
        scheme = "https"
        parsed = None

    if not host or parsed is None:
        return {
            "canonical_url": "",
            "hostname": "",
            "registrable_domain": "unknown_domain",
            "hosting_provider": "unknown",
            "tenant_identifier": "unknown_domain",
            "evaluation_group_id": "unknown_domain",
            "near_dup_key": "",
        }

    try:
        host_ascii = host.encode("idna").decode("ascii")
    except Exception:
        host_ascii = host

    port = ""
    try:
        if parsed.port and not ((scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443)):
            port = f":{parsed.port}"
    except ValueError:
        port = ""

    path = parsed.path or "/"
    canon = urlunparse((scheme, f"{host_ascii}{port}", path, parsed.params, parsed.query, ""))
    near_dup_host = host_ascii[4:] if host_ascii.startswith("www.") else host_ascii
    near_dup_key = f"{near_dup_host}{path.rstrip('/') or '/'}"

    if IPV4_RE.match(host_ascii) or ":" in host_ascii:
        return {
            "canonical_url": canon,
            "hostname": host_ascii,
            "registrable_domain": host_ascii,
            "hosting_provider": "ip_literal",
            "tenant_identifier": host_ascii,
            "evaluation_group_id": host_ascii,
            "near_dup_key": near_dup_key,
        }

    reg_domain = extract_registrable_domain(host_ascii)
    provider = "independent_domain"
    tenant_id = reg_domain

    for paas in KNOWN_PAAS_PROVIDERS:
        if host_ascii == paas:
            provider = paas
            tenant_id = paas
            break
        if host_ascii.endswith("." + paas):
            provider = paas
            sub = host_ascii[: -(len(paas) + 1)]
            # Tenant root is the rightmost label before the PaaS suffix (e.g. a.b.vercel.app -> b.vercel.app)
            tenant_root = sub.split(".")[-1]
            tenant_id = f"{tenant_root}.{paas}"
            break

    return {
        "canonical_url": canon,
        "hostname": host_ascii,
        "registrable_domain": reg_domain,
        "hosting_provider": provider,
        "tenant_identifier": tenant_id,
        "evaluation_group_id": tenant_id,
        "near_dup_key": near_dup_key,
    }
