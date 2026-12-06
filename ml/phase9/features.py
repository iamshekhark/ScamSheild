"""Importable Phase 9 URL feature extractor for shadow-only model training and inference."""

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
from url_model.feature_extraction import extract_single_url_features  # noqa: E402

RISKY_TLDS = {
    "xyz", "top", "click", "buzz", "club", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "site", "online", "shop", "work", "live", "support", "ru",
}
BRAND_KEYWORDS = (
    "paypal", "paytm", "amazon", "google", "microsoft", "apple", "sbi",
    "hdfc", "icici", "razorpay", "irctc", "netflix", "github", "uipath",
)


def extract_v2_structured_features(url: str) -> List[float]:
    base = extract_single_url_features(url)
    canon, host, reg = canonicalize_url(url)
    try:
        parsed = urlparse(canon)
        query = (parsed.query or "").lower()
    except Exception:
        query = ""

    host_labels = [p for p in host.split(".") if p]
    tld = host_labels[-1] if host_labels else ""
    reg_label = reg.split(".")[0] if reg else ""

    is_gov_or_edu = 1.0 if (
        tld in ("gov", "edu", "mil", "int", "sbi")
        or reg.endswith((".gov.in", ".nic.in", ".ac.in", ".gov.uk", ".ac.uk", ".edu.au", ".gov.au"))
    ) else 0.0
    has_oauth_params = 1.0 if any(
        k in query for k in ("client_id=", "redirect_uri=", "response_type=", "code_challenge=", "scope=")
    ) else 0.0
    brand_in_subdomain_only = 1.0 if any(b in host and b not in reg_label for b in BRAND_KEYWORDS) else 0.0
    brand_with_hyphen_in_reg = 1.0 if any(b in reg_label and "-" in reg_label for b in BRAND_KEYWORDS) else 0.0

    return base + [
        is_gov_or_edu,
        has_oauth_params,
        brand_in_subdomain_only,
        brand_with_hyphen_in_reg,
        float(len(host_labels)),
        1.0 if tld in RISKY_TLDS else 0.0,
    ]


def url_host_path_text(url: str) -> str:
    canon, host, _ = canonicalize_url(url)
    if not canon:
        return ""
    try:
        p = urlparse(canon)
        return f"{p.scheme}://{host}{p.path or '/'}"
    except Exception:
        return canon


class Phase9UrlFeaturizer(BaseEstimator, TransformerMixin):
    def __init__(self, max_features: int = 3500):
        self.max_features = max_features
        self.tfidf = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=max_features, lowercase=True)
        self.scaler = StandardScaler()

    def fit(self, urls: List[str], y=None):
        texts = [url_host_path_text(u) for u in urls]
        struct = np.array([extract_v2_structured_features(u) for u in urls], dtype=float)
        self.tfidf.fit(texts)
        self.scaler.fit(struct)
        return self

    def transform(self, urls: List[str]):
        texts = [url_host_path_text(u) for u in urls]
        struct = np.array([extract_v2_structured_features(u) for u in urls], dtype=float)
        x_text = self.tfidf.transform(texts)
        x_struct = csr_matrix(self.scaler.transform(struct))
        return hstack([x_text, x_struct]).tocsr()
