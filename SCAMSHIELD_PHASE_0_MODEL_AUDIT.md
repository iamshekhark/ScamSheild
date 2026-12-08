# ScamShield — Phase 0: Model Architecture, Validation & Security Audit

**Date:** 2026-12-08  
**Mode:** Strictly Read-Only Audit (no models trained, retrained, promoted, or integrated; no code/datasets/dependencies modified)  
**Projects Audited:**
1. **Existing ScamShield Extension & Backend:** `c:\vs code\scamshield-extension`
2. **Friend's ScamShield Main Website Project:** `c:\vs code\Scam Sheild`

---

## 1. Existing ScamShield Extension & Backend Architecture (`scamshield-extension`)

| Capability | Runtime Location & Files | Inputs / Outputs / Preprocessing | Scoring & Confidence | Integration Boundaries |
|---|---|---|---|---|
| **URL Detection** | Extension ([rules.js](file:///c:/vs%20code/scamshield-extension/extension/rules.js), [ml_inference.js](file:///c:/vs%20code/scamshield-extension/extension/ml_inference.js)); Edge ([detectionEngine.ts](file:///c:/vs%20code/scamshield-extension/supabase/functions/_shared/detectionEngine.ts)) | URL string → scheme/SSRF/userinfo/punycode/shortener/TLD/typosquatting/edit-distance rules + optional char-ngram TF-IDF LogReg (`extension/models/url_classifier.json`) | Deterministic floor (`critical=90`, `high=70`, `medium=30`, `low=10`); offline ML capped and disabled by `disabled_insufficient_sample_size` in [model_manifest.json](file:///c:/vs%20code/scamshield-extension/extension/models/model_manifest.json) | MV3 CSP (`script-src 'self'`), pure JS `ScamML` (`<= 0.00005` parity with sklearn) |
| **Email & Message Detection** | Extension ([rules.js](file:///c:/vs%20code/scamshield-extension/extension/rules.js)); Edge (`scan-email`, `analyze-scam`, [detectionEngine.ts](file:///c:/vs%20code/scamshield-extension/supabase/functions/_shared/detectionEngine.ts)) | Sender display name + domain + subject + body → spoofing, OTP/UPI/digital-arrest/job/prize/KYC/BEC rules with negation guards + `text_email_classifier.json` (disabled) | `calculateDeterministicScore()` + `combineHybridScore()` (AI cannot downgrade deterministic `>=70`) | Isolated from website scanning (`text_email` model never invoked on website content) |
| **Website Intelligence** | Edge (`inspect-website/index.ts`); Local Python ([website_intelligence/](file:///c:/vs%20code/scamshield-extension/website_intelligence/evidence_engine.py)); Dashboard ([WebsiteInspector.tsx](file:///c:/vs%20code/scamshield-extension/dashboard/src/components/WebsiteInspector.tsx)) | SSRF-hardened static fetch (`SafeWebsiteFetcher`, 512 KB cap, 5 redirects) → BeautifulSoup form/input/label extraction, 13-category field classifier, PSL-aware 7-state destination analyzer, brand/context/iframe/JS analyzers | Deterministic evidence combinations + independent `static_html_status`, `overall_inspection_status`, and `dimension_statuses` | Local FastAPI (`127.0.0.1:8790/v1/inspect`); shadow ML `production_active: false` |
| **Brand Impersonation** | [detectionEngine.ts](file:///c:/vs%20code/scamshield-extension/supabase/functions/_shared/detectionEngine.ts), [brand_analyzer.py](file:///c:/vs%20code/scamshield-extension/website_intelligence/brand_analyzer.py) | Hostname + title + headings + image `alt` + form destinations vs. `TRUSTED_BRANDS` | Separates `brands_mentioned`, `brand_visually_imitated`, `domain_impersonation_suspected`, `domain_ownership_verified`, `credential_submission_destination_suspicious` | Domain-boundary-aware (no unconditional brand-name matching) |
| **Payment Fraud** | Extension (`rules.js`, `payment_classifier.json`); Edge (`verify-payment-risk`, `check-payment-reputation`); Python (`ml/upi_verifier/`) | UPI VPA / payment URL / QR / UTR → reverse-collect PIN traps, handle registry verification | Deterministic rules + `payment_classifier.json` (`disabled_insufficient_sample_size`, 44 samples) | Always marks `payment_status: "unverified"` without PSP lookup |
| **Shadow ML Service** | [ml/shadow_service/app.py](file:///c:/vs%20code/scamshield-extension/ml/shadow_service/app.py), [contract.py](file:///c:/vs%20code/scamshield-extension/ml/shadow_service/contract.py), [registry.json](file:///c:/vs%20code/scamshield-extension/ml/artifacts/registry.json) | Bearer-authenticated FastAPI (`POST /v1/shadow/url`, `POST /v1/shadow/website`), 64 KB cap, 120 req/min rate limit, SHA-256 artifact check | Calibrated shadow models (`url-model-v1.0.0`, `website-content-model-v1.1.0`, `v1.2.0`), strictly `production_active: false` | Refuses to load any model with `production_active: true` |
| **Gemini Explanation Layer** | [geminiClient.ts](file:///c:/vs%20code/scamshield-extension/supabase/functions/_shared/geminiClient.ts), `AiInsightsPanel.tsx` | `<UNTRUSTED_CONTENT>` prompt-injection boundary, structured JSON schema | Supplements deterministic rules; never overrides `>=70` deterministic threats | Optional (`allow_ai`), falls back to `rules_only` |

---

## 2. Friend's Project Model Architecture (`c:\vs code\Scam Sheild\backend\`)

Inspected all 6 artifacts in `c:\vs code\Scam Sheild\backend\ml\artifacts\` and runtime wrappers in `backend\app\detection\`:

1. **`text_model.joblib` (393.8 KB on disk? Observed: 939.4 KB):**
   - **Contents:** `CalibratedClassifierCV` (Platt Sigmoid Scaling over `LinearSVC`) + `FeatureUnion(Word ngrams 1–2 [max 8k], Char_wb ngrams 3–5 [max 8k])`, `threshold: 0.49`, `random_seed: 42`.
   - **Preprocessing (`prepare_text_dataset.py`):** Lowercases text and normalizes URLs → `<URL>`, phones → `<PHONE>`, money → `<MONEY>`, codes/OTPs → `<CODE>`.
   - **Reported Metrics (`final_evaluation.json`):** Holdout (`n=792`): Acc `98.86%`, F1 `0.9557`, ECE `0.0116`. Independent OOD (`n=75`): Acc `88.00%`, Prec `93.88%`, Rec `88.46%`, F1 `0.9109`, ECE `0.1106` (3 FP, 6 FN out of 75).
2. **`text_cnn_model.keras` (6,786.4 KB) + `text_cnn_bundle.joblib` (172.0 KB):**
   - **Contents:** Keras 1D Multi-Scale Conv1D (filters 3, 4, 5; `embedding_dim=64`, `vocab_size=8000`, `max_len=100`, `threshold=0.40`) + `TextTokenizer` dictionary (`ml.training.train_cnn_model.TextTokenizer`).
   - **Reported Metrics (`cnn_evaluation_report.json`):** Holdout (`n=800`): Acc `98.12%`, F1 `0.9309` (no independent OOD evaluation reported for TextCNN).
3. **`url_model.joblib` (248.9 KB):**
   - **Contents:** `LogisticRegression` + `TfidfVectorizer` + standardized 15-feature lexical extractor (`url_features.py`: length, label length, hyphens, subdomains, path depth, digit/vowel ratios, Shannon entropy, target/lure/pressure tokens, HTTP flag, suspicious TLD, IP/userinfo/redirect, homoglyph/digraph mix), `threshold: 0.70`.
   - **Wrapper (`ml_url_classifier.py`):** `_is_exempt()` unconditionally exempts `localhost`, `URL_SHORTENERS`, and `_ALL_OFFICIAL` registrable domains.
4. **`url_cnn_model.keras` (620.1 KB) + `url_cnn_bundle.joblib` (1.3 KB):**
   - **Contents:** Keras Hybrid CharCNN (Conv1D 3/5/7) + 14/15 standardized lexical features (`lex_mean`, `lex_std`, `CharTokenizer`, `threshold: 0.73`).
   - **Reported Metrics (`url_cnn_evaluation_report.json`):** Holdout (`n=264`): Acc `99.62%`, F1 `0.997`, FPR `1.0%`.

---

## 3. Validation Audit (Leakage, Calibration & OOD Findings)

- **Critical Finding — Synthetic URL Generator (`prepare_url_dataset.py`):** All 1,934 records in `prepared_urls.jsonl` (`train=1374`, `dev=296`, `holdout=264`) are **100% synthetically generated** from templates (`_build_url_samples()`). Although domain-disjoint splitting was enforced (`0` domain overlap), the `99.62%` holdout accuracy **does not represent real-world URL detection performance**.
- **Small Independent OOD Set (`n=75`):** Only `text_model.joblib` was evaluated on an independent OOD set (`n=75`: 52 positive, 23 negative). On that set, ECE degraded from `0.0116` (holdout) to **`0.1106`** (overconfident probabilities) with 3/23 legitimate false positives (`13.0%` FPR).
- **Text Normalization Shortcut Risk:** `baseline_audit.md` documented that `<MONEY>`, `<CODE>`, `<URL>` tokens caused high false-positive rates on legitimate bank/OTP SMS in the baseline; enrichment reduced but did not eliminate OOD calibration drift (`ECE=0.1106`).
- **Missing Real-World & Form/Website Validation:** None of the friend's 6 artifacts were trained or evaluated on **HTML forms, input fields, or website DOMs**.

---

## 4. Security & Privacy Findings

1. **Pickle / Joblib Deserialization Risk:** All `.joblib` files (`text_model.joblib`, `url_model.joblib`, `text_cnn_bundle.joblib`, `url_cnn_bundle.joblib`) use Python `pickle` serialization, which can execute arbitrary code if loaded from untrusted sources. Unlike `scamshield-extension/ml/shadow_service/app.py` (which enforces SHA-256 verification against `registry.json`), the friend's artifacts have **no SHA-256 manifest** in `backend/ml/artifacts/`.
2. **Scikit-Learn Version Mismatch:** Friend's `.joblib` models were serialized with **`scikit-learn 1.7.2`**, whereas `scamshield-extension` runs **`scikit-learn 1.9.1`** (triggering `InconsistentVersionWarning` on load). Direct unpickling in production is unsafe and unsupported across major/minor sklearn versions.
3. **Heavy Runtime Dependency Mismatch:** `.keras` models require `tensorflow`/`keras` (not installed in `scamshield-extension`, incompatible with Chrome Extension MV3 and Deno Edge Functions).
4. **Unconditional Whitelisting in `ml_url_classifier.py`:** `_is_exempt()` bypasses ML scoring for `URL_SHORTENERS` (`bit.ly`, `tinyurl`) and `_ALL_OFFICIAL` domains—incompatible with `scamshield-extension` Rule 5 ("Do not introduce unconditional domain whitelists").
5. **Secrets & Environment Files:** Both repositories contain `.env` files (not printed or read for secret values); `.env.example` in `Scam Sheild` uses placeholder values.

---

## 5. Recommended Training Sequence (Future Authorized Phases)
1. **Do NOT load friend's `.joblib` or `.keras` binaries directly into the extension or production.**
2. **Reuse preprocessing & lexical ideas (not binaries):** Port `url_features.py` (15 lexical features) and `prepare_text_dataset.py` normalization concepts into `scamshield-extension/ml/` as pure-code feature extractors.
3. **Retrain from clean, provenance-verified datasets under `scikit-learn 1.9.1`** (keeping `scamshield-extension`'s domain/template-grouped splits):
   - *Step A (Message/SMS Model):* Evaluate adding CC-BY-4.0 UCI SMS + real-world transactional templates to `splits_v4/message_*` (never mixing with email or website HTML), train a calibrated LinearSVC/LogReg + `model_manifest.json` / `registry.json` SHA-256 entry in **shadow mode**.
   - *Step B (URL Model):* Keep `scamshield-extension`'s real-world `phase9_6` / `splits_v2` URLs as primary; optionally use friend's synthetic `typosquat` / `subdomain_trick` patterns only as **hard-negative/adversarial evaluation**, never as proof of real-world accuracy.
   - *Step C (Extension Offline JSON Export):* Export pure-JS `TfidfVectorizer + LogisticRegression` JSON weights (`ml_inference.js`) only after passing the 1,000+ human-reviewed sample gate and `<1%` legitimate FPR gate.
