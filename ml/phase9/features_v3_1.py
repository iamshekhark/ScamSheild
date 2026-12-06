"""
ScamShield Phase 9.2 — URL Feature Extractor v3.1.0 (url-feat-v3.0.0)
Improves detection of brand/credential subdomains and PaaS-hosted phishing
WITHOUT flagging multi-tenant hosting platforms (Vercel, Framer, GitHub Pages, etc.) alone.
"""

import os
import re
import sys
from typing import List
from urllib.parse import urlparse

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "phase9")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from build_intelligence_dataset import canonicalize_url  # noqa: E402
from phase9.features import extract_v2_structured_features, url_host_path_text  # noqa: E402

PAAS_SUFFIXES = (
    "framer.website", "vercel.app", "netlify.app", "github.io", "gitlab.io",
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "herokuapp.com",
    "webflow.io", "wixsite.com", "blogspot.com", "000webhostapp.com",
)

EXTENDED_BRAND_KEYWORDS = (
    "paypal", "paytm", "amazon", "google", "microsoft", "apple", "sbi",
    "hdfc", "icici", "razorpay", "irctc", "netflix", "github", "uipath",
    "caixa", "santander", "bradesco", "itau", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "binance", "coinbase", "metamask",
    "dhl", "fedex", "usps", "adobe", "dropbox", "docusign",
)

SUSPICIOUS_SUBDOMAIN_TOKENS = (
    "signin", "signincorrect", "login", "logon", "verify", "verification",
    "secure", "security", "update", "kyc", "auth", "oauth", "billing",
    "wallet", "confirm", "recover", "unlock", "suspended", "alert",
)

SHORT_RANDOM_HYPHEN_RE = re.compile(r"^[a-z]{1,4}-[a-z0-9]{3,6}$")


def extract_v3_1_structured_features(url: str) -> List[float]:
    base22 = extract_v2_structured_features(url)
    canon, host, reg = canonicalize_url(url)
    try:
        parsed = urlparse(canon)
        query = (parsed.query or "").lower()
    except Exception:
        query = ""

    is_paas = 1.0 if any(host == p or host.endswith("." + p) for p in PAAS_SUFFIXES) else 0.0
    reg_label = reg.split(".")[0] if reg else ""
    subdomain_part = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) and len(host) > len(reg) else ""
    first_label = host.split(".")[0] if host else ""

    intl_brand_in_subdomain = 1.0 if any(
        b in subdomain_part and b not in reg_label for b in EXTENDED_BRAND_KEYWORDS
    ) else 0.0
    suspicious_sub_hit = 1.0 if any(tok in subdomain_part for tok in SUSPICIOUS_SUBDOMAIN_TOKENS) else 0.0
    paas_suspicious_sub = 1.0 if (is_paas > 0 and (suspicious_sub_hit > 0 or intl_brand_in_subdomain > 0)) else 0.0
    paas_random_hyphen = 1.0 if (is_paas > 0 and SHORT_RANDOM_HYPHEN_RE.match(first_label)) else 0.0
    has_external_redirect_param = 1.0 if ("next=http" in query or "redirect=http" in query or "url=http" in query) else 0.0

    # Note: is_paas alone is NOT a threat signal; only interaction features (paas + suspicious/brand/random) carry risk
    return base22 + [
        intl_brand_in_subdomain,
        suspicious_sub_hit,
        paas_suspicious_sub,
        paas_random_hyphen,
        has_external_redirect_param,
    ]


class Phase9_2UrlFeaturizer(BaseEstimator, TransformerMixin):
    def __init__(self, max_features: int = 3500):
        self.max_features = max_features
        self.tfidf = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=max_features, lowercase=True)
        self.scaler = StandardScaler()

    def fit(self, urls: List[str], y=None):
        texts = [url_host_path_text(u) for u in urls]
        struct = np.array([extract_v3_1_structured_features(u) for u in urls], dtype=float)
        self.tfidf.fit(texts)
        self.scaler.fit(struct)
        return self

    def transform(self, urls: List[str]):
        texts = [url_host_path_text(u) for u in urls]
        struct = np.array([extract_v3_1_structured_features(u) for u in urls], dtype=float)
        x_text = self.tfidf.transform(texts)
        x_struct = csr_matrix(self.scaler.transform(struct))
        return hstack([x_text, x_struct]).tocsr()
