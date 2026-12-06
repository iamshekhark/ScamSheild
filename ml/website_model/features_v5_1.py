"""
ScamShield Phase 5.1 — Website URL + Content + DOM Feature Extraction
Extends Phase 5 website features without modifying features.py or website-content-model-v1.0.0.
Combines:
- URL character n-gram TF-IDF (host + path + query)
- Title + visible page text word TF-IDF
- 14 Phase 5 DOM/content structured features + 10 URL/domain structural features (24 total)
"""

import os
import re
import sys
from typing import Any, Dict, List
from urllib.parse import urlparse

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from prepare_datasets import scrub_pii  # noqa: E402
from quality_analyzer import normalize_text  # noqa: E402
from website_model.features import extract_website_structured_features  # noqa: E402

PREPROCESSING_VERSION_V5_1 = "website-prep-v1.1.0"

SUSPICIOUS_TLDS = {
    "xyz", "top", "icu", "club", "buzz", "click", "site", "online",
    "tk", "ml", "ga", "cf", "gq", "pw", "work", "support", "cam", "cfd",
}

BRAND_SPOOF_RE = re.compile(
    r"(?:amaz0n|amazon|irctc|paytm|paytrn|hdfc|sbi|icici|razorpay|raz0rpay|microsoft|micr0soft|google|g00gle|github|githuub|flipkart|phonepe)",
    re.IGNORECASE,
)
IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _normalize_url_text(raw_url: str) -> str:
    s = str(raw_url or "").strip()
    if s.startswith("http://ftp://"):
        s = s[len("http://"):]
    return s.lower()


def extract_website_url_features(records: List[Dict[str, Any]]) -> np.ndarray:
    rows = []
    for r in records:
        raw = _normalize_url_text(r.get("url") or "")
        try:
            parsed = urlparse(raw if "://" in raw else f"http://{raw}")
            host = (parsed.hostname or "").lower()
            path = parsed.path or ""
            query = parsed.query or ""
        except Exception:
            host, path, query = "", "", ""

        labels = [p for p in host.split(".") if p]
        tld = labels[-1] if labels else ""
        sub_count = max(0, len(labels) - 2)
        hyphen_cnt = host.count("-")
        digit_ratio = (sum(1 for c in host if c.isdigit()) / max(len(host), 1))
        has_ip = 1.0 if IPV4_HOST_RE.match(host) else 0.0
        has_puny = 1.0 if "xn--" in host else 0.0
        susp_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
        has_brand_susp = 1.0 if (BRAND_SPOOF_RE.search(host) and (susp_tld > 0 or hyphen_cnt >= 2 or not r.get("is_https", parsed.scheme == "https"))) else 0.0

        rows.append([
            float(len(raw)),
            float(len(path)),
            float(len(query)),
            float(sub_count),
            float(hyphen_cnt),
            float(digit_ratio),
            has_ip,
            has_puny,
            susp_tld,
            has_brand_susp,
        ])
    return np.asarray(rows, dtype=np.float64)


def extract_website_all_structured_v5_1(records: List[Dict[str, Any]]) -> np.ndarray:
    dom_feats = extract_website_structured_features(records)
    url_feats = extract_website_url_features(records)
    return np.hstack([dom_feats, url_feats])


class WebsiteHybridV51Featurizer:
    """Combines URL char TF-IDF, title+body word TF-IDF, and 24 URL+DOM structured features."""

    def __init__(self, max_url_features: int = 8000, max_word_features: int = 5000):
        self.url_vec = TfidfVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), max_features=max_url_features, sublinear_tf=True, min_df=2
        )
        self.word_vec = TfidfVectorizer(
            analyzer="word", ngram_range=(1, 2), max_features=max_word_features, sublinear_tf=True, min_df=2
        )
        self.scaler = StandardScaler(with_mean=False)
        self._fitted = False

    def _url_texts(self, records: List[Dict[str, Any]]) -> List[str]:
        out = []
        for r in records:
            raw = _normalize_url_text(r.get("url") or "")
            raw = re.sub(r"^https?://", "", raw)
            out.append(raw)
        return out

    def _content_texts(self, records: List[Dict[str, Any]]) -> List[str]:
        return [
            scrub_pii(normalize_text(f"{r.get('title', '')} {r.get('body_text', r.get('content', ''))}"))
            for r in records
        ]

    def fit_transform(self, records: List[Dict[str, Any]]):
        Xu = self.url_vec.fit_transform(self._url_texts(records))
        Xw = self.word_vec.fit_transform(self._content_texts(records))
        Xs = self.scaler.fit_transform(extract_website_all_structured_v5_1(records))
        self._fitted = True
        return hstack([Xu, Xw, csr_matrix(Xs)]).tocsr()

    def __call__(self, records: List[Dict[str, Any]]):
        if not self._fitted:
            raise RuntimeError("WebsiteHybridV51Featurizer must be fitted before calling.")
        Xu = self.url_vec.transform(self._url_texts(records))
        Xw = self.word_vec.transform(self._content_texts(records))
        Xs = self.scaler.transform(extract_website_all_structured_v5_1(records))
        return hstack([Xu, Xw, csr_matrix(Xs)]).tocsr()


class WebsiteTfidfOnlyV51Featurizer:
    """URL char TF-IDF + Title/Body word TF-IDF baseline (no structured DOM features)."""

    def __init__(self, max_url_features: int = 8000, max_word_features: int = 5000):
        self.url_vec = TfidfVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), max_features=max_url_features, sublinear_tf=True, min_df=2
        )
        self.word_vec = TfidfVectorizer(
            analyzer="word", ngram_range=(1, 2), max_features=max_word_features, sublinear_tf=True, min_df=2
        )
        self._fitted = False

    def _url_texts(self, records: List[Dict[str, Any]]) -> List[str]:
        return [re.sub(r"^https?://", "", _normalize_url_text(r.get("url") or "")) for r in records]

    def _content_texts(self, records: List[Dict[str, Any]]) -> List[str]:
        return [
            scrub_pii(normalize_text(f"{r.get('title', '')} {r.get('body_text', r.get('content', ''))}"))
            for r in records
        ]

    def fit_transform(self, records: List[Dict[str, Any]]):
        Xu = self.url_vec.fit_transform(self._url_texts(records))
        Xw = self.word_vec.fit_transform(self._content_texts(records))
        self._fitted = True
        return hstack([Xu, Xw]).tocsr()

    def __call__(self, records: List[Dict[str, Any]]):
        if not self._fitted:
            raise RuntimeError("WebsiteTfidfOnlyV51Featurizer must be fitted before calling.")
        Xu = self.url_vec.transform(self._url_texts(records))
        Xw = self.word_vec.transform(self._content_texts(records))
        return hstack([Xu, Xw]).tocsr()
