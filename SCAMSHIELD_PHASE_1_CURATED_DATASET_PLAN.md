# ScamShield — Phase 1: Candidate Dataset Classification & Curation Plan

**Date:** 2026-12-08  
**Mode:** Strictly Read-Only Plan (no datasets modified, no training executed)

## 1. Candidate Dataset Classifications

| Dataset | Task | Classification | Justification |
|---|---|---|---|
| `scamshield-extension/scamshield-intelligence/phase9_6/` (excl. `locked_final_test.csv`) | URL | **APPROVED_FOR_CANDIDATE_TRAINING** | Deduplicated, PSL-grouped, contamination-registered (`1,960` excluded), SHA-256 inventoried. |
| `scamshield-extension/ml/datasets/splits_v2/url_*` | URL | **APPROVED_FOR_CANDIDATE_TRAINING** | PSL-grouped, 0 duplicates, verifiable public feed provenance. |
| `Scam Sheild/backend/ml/datasets/prepared_urls.jsonl` | URL | **APPROVED_FOR_ADVERSARIAL_TESTING** | 100% synthetic templates (`_build_url_samples()`); **must NOT be used for ordinary training or real-world accuracy claims**, but useful for synthetic typosquat/homoglyph regression testing. |
| `scamshield-extension/ml/datasets/splits_v2/email_*` | Email | **APPROVED_FOR_CANDIDATE_TRAINING** | Template-hash grouped, 0 duplicates, verifiable public email corpora. |
| `scamshield-extension/ml/datasets/splits_v4/message_*` | Message / SMS | **APPROVED_FOR_CANDIDATE_TRAINING** | Clean splits, 0 exact duplicates; requires expanding `phishing` minority class (`n=76`). |
| `Scam Sheild/backend/ml/datasets/prepared_samples.jsonl` | Message / SMS | **REQUIRES_MANUAL_REVIEW** | 4,767 records duplicate UCI SMS already in `splits_v4`; the ~483 non-overlapping enrichment records (transactional ham + cyber lures) require deduplication, source provenance tagging, and human review before adding to `splits_v4/message_train.json`. |
| `scamshield-extension/ml/datasets/splits_v5_1/website_*` | Website HTML/DOM | **APPROVED_FOR_CANDIDATE_TRAINING** (Shadow-only) | Clean splits (`n=12,198`); shadow-only until `3,000`-domain live FPR checkpoint is met. |
| `scamshield-extension/ml/datasets/splits_v4/ocr_*` | OCR | **REQUIRES_MANUAL_REVIEW** | Only `113` samples; needs real-world screenshot/OCR collection. |
| `scamshield-extension/ml/datasets/processed/payment_dataset.json` | Payment | **REQUIRES_MANUAL_REVIEW** | Only `44` samples (`75%` FPR in `MODEL_CARD.md`); insufficient for ML activation. |
| `Scam Sheild/backend/evaluation/labeled_samples{,_v3}.jsonl` | Mixed | **APPROVED_FOR_ADVERSARIAL_TESTING** | Small (`52` / `60`) synthetic/curated smoke fixtures only; never use as training data or real-world accuracy proof. |

*(No dataset was classified `INSUFFICIENT_PROVENANCE` or `REJECTED` wholesale, though `prepared_urls.jsonl` is **rejected for ordinary training** and restricted strictly to adversarial/synthetic testing.)*

## 2. Missing Real-World Data Requirements
1. **Verified Legitimate Transactional Messages & Modern Indian Phishing SMS:** Needed to expand `splits_v4/message_*` (`phishing` currently `n=76`) without relying on synthetic templates.
2. **Form-Extracted Website HTML Corpus:** Needed for future `website_intelligence` ML models (real-world login/checkout/KYC pages with extracted form/destination features, distinct from raw text).
3. **Payment Fraud & OCR Corpus:** `payment_dataset.json` (`n=44`) and `ocr_*` (`n=113`) require >=1,000 human-reviewed samples per class before any ML gate can pass.

## 3. Recommended Collection & Curation Strategy (Future Authorized Phase)
1. **Preserve Locked Sets:** Never alter `phase9_6/locked_final_test.csv` or `provider_heldout_eval.csv`.
2. **Extract & Review Non-Overlapping Message Enrichment:** Isolate the ~483 unique records in `prepared_samples.jsonl` that do not overlap `splits_v4/message_*`, normalize and deduplicate against `splits_v4/message_{validation,test}.json` first to guarantee zero leakage, and submit for manual label review.
3. **Keep Tasks Strictly Isolated:** Never mix SMS/message, email, URL, website HTML, OCR, or payment records into a single classifier.
