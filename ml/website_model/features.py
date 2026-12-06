"""
ScamShield Phase 5 — Website Content Feature Extraction
Extracts website-specific features (never reusing email-only sender/subject assumptions):
- Title + visible page text (word + char TF-IDF)
- Structured DOM/HTML/behavioural features: password/OTP/card inputs, external form action,
  external link ratio, redirect count, popup/download flags, UPI IDs, phone numbers,
  HTTPS flag, contextual prize-to-payment link, coercion/urgency, and anti-phishing negation.
"""

import os
import re
import sys
from typing import Any, Dict, List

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

PREPROCESSING_VERSION = "website-prep-v1.0.0"

WEBSITE_STRUCTURED_FEATURE_NAMES = [
    "text_length",
    "has_password_input",
    "has_otp_input",
    "has_card_input",
    "external_form_action",
    "external_link_ratio",
    "redirect_count",
    "has_suspicious_download",
    "has_upi_id",
    "has_phone_number",
    "is_https",
    "coercion_hits",
    "contextual_prize_fee",
    "negation_guard",
]

COERCION_RE = re.compile(r"\b(?:account\s+suspended|blocked|deactivated|digital\s+arrest|legal\s+action|anydesk|teamviewer)\b", re.IGNORECASE)
PRIZE_FEE_RE = re.compile(r"\b(?:won|winner|lottery|jackpot|prize)\b.{0,100}\b(?:pay|deposit|fee|processing)\b", re.IGNORECASE)
NEGATION_RE = re.compile(r"\b(?:never|do\s+not|don't)\s+(?:share|give|send)\b.{0,30}\b(?:otp|pin|password)\b", re.IGNORECASE)
UPI_RE = re.compile(r"\b[a-zA-Z0-9.\-_]{2,64}@(?:okhdfcbank|okaxis|oksbi|okicici|ybl|ibl|axl|paytm|sbi|upi)\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?:\+?91[\s-]?)?[6-9]\d{9}\b")


def extract_website_structured_features(records: List[Dict[str, Any]]) -> np.ndarray:
    rows = []
    for r in records:
        title = normalize_text(str(r.get("title") or ""))
        body = scrub_pii(normalize_text(str(r.get("body_text") or r.get("content") or "")))
        full = f"{title} {body}".strip()
        lower = full.lower()
        rows.append([
            float(len(full)),
            1.0 if r.get("has_password_input") else 0.0,
            1.0 if r.get("has_otp_input") else 0.0,
            1.0 if r.get("has_card_input") else 0.0,
            1.0 if r.get("external_form_action") else 0.0,
            float(r.get("external_link_ratio", 0.0)),
            float(r.get("redirect_count", 0)),
            1.0 if r.get("has_suspicious_download") else 0.0,
            1.0 if (r.get("has_upi_id") or UPI_RE.search(full)) else 0.0,
            1.0 if (r.get("has_phone_number") or PHONE_RE.search(full)) else 0.0,
            1.0 if r.get("is_https", True) else 0.0,
            float(len(COERCION_RE.findall(lower))),
            1.0 if PRIZE_FEE_RE.search(lower) else 0.0,
            1.0 if NEGATION_RE.search(lower) else 0.0,
        ])
    return np.asarray(rows, dtype=np.float64)


class WebsiteHybridFeaturizer:
    """Combines website title+body word TF-IDF with scaled DOM/behavioural features."""

    def __init__(self, max_features: int = 3000):
        self.word_vec = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), max_features=max_features, sublinear_tf=True, min_df=1)
        self.scaler = StandardScaler(with_mean=False)
        self._fitted = False

    def _texts(self, records: List[Dict[str, Any]]) -> List[str]:
        return [
            scrub_pii(normalize_text(f"{r.get('title', '')} {r.get('body_text', r.get('content', ''))}"))
            for r in records
        ]

    def fit_transform(self, records: List[Dict[str, Any]]):
        Xw = self.word_vec.fit_transform(self._texts(records))
        Xs = self.scaler.fit_transform(extract_website_structured_features(records))
        self._fitted = True
        return hstack([Xw, csr_matrix(Xs)]).tocsr()

    def __call__(self, records: List[Dict[str, Any]]):
        if not self._fitted:
            raise RuntimeError("WebsiteHybridFeaturizer must be fitted first.")
        Xw = self.word_vec.transform(self._texts(records))
        Xs = self.scaler.transform(extract_website_structured_features(records))
        return hstack([Xw, csr_matrix(Xs)]).tocsr()
