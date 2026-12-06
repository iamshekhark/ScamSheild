"""
ScamShield Phase 9.3 — Context-Aware URL Feature Extractor (url-feat-v3.2.0).
Fixes shared-hosting bias by:
1. Stripping the bare multi-tenant PaaS provider suffix (vercel.app, framer.website, github.io, etc.)
   from char_wb TF-IDF text so the vectorizer evaluates tenant subdomain + path rather than
   memorizing the hosting provider itself as malicious.
2. Preserving all 27 structured lexical & brand-mismatch interaction features without ever
   penalizing hosting-provider identity alone.
"""

import os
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
from phase9.features_v3_1 import PAAS_SUFFIXES, extract_v3_1_structured_features  # noqa: E402


def context_aware_url_text(url: str) -> str:
    """
    For multi-tenant PaaS hosts (e.g. `tenant.vercel.app/docs`), strip the provider suffix
    (`vercel.app`) from char_wb TF-IDF input and replace with a neutral `<paas>` token so
    char n-grams focus on tenant subdomain + path instead of provider bias.
    """
    canon, host, _ = canonicalize_url(url)
    if not canon:
        return ""
    try:
        p = urlparse(canon)
        path = p.path or "/"
        for suffix in PAAS_SUFFIXES:
            if host.endswith("." + suffix):
                tenant = host[: -(len(suffix) + 1)]
                return f"{p.scheme}://{tenant}.paas{path}"
        return f"{p.scheme}://{host}{path}"
    except Exception:
        return canon


class Phase9_3UrlFeaturizer(BaseEstimator, TransformerMixin):
    def __init__(self, max_features: int = 3500):
        self.max_features = max_features
        self.tfidf = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=max_features, lowercase=True)
        self.scaler = StandardScaler()

    def fit(self, urls: List[str], y=None):
        texts = [context_aware_url_text(u) for u in urls]
        struct = np.array([extract_v3_1_structured_features(u) for u in urls], dtype=float)
        self.tfidf.fit(texts)
        self.scaler.fit(struct)
        return self

    def transform(self, urls: List[str]):
        texts = [context_aware_url_text(u) for u in urls]
        struct = np.array([extract_v3_1_structured_features(u) for u in urls], dtype=float)
        x_text = self.tfidf.transform(texts)
        x_struct = csr_matrix(self.scaler.transform(struct))
        return hstack([x_text, x_struct]).tocsr()
