# ScamShield Known Issues Tracking Log

This file tracks all identified defects, architectural concerns, and security findings across the ScamShield platform.

---

## Active & Under-Remediation Issues

*(None currently active. All Phase 1 through Phase 8 items resolved and verified.)*

---

## Resolved Issues & Audit Remediations

### [ML-01] Hybrid Machine Learning Pipeline & Offline Browser Inference Integration
* **Severity:** High / Architectural Enhancement
* **Status:** Resolved & Verified
* **Trigger:** Implementation of hybrid ML pipeline (Character n-gram TF-IDF + Logistic Regression) with offline browser inference in Manifest V3.
* **Resolution:**
  1. Built reproducible dataset preparation pipeline (`ml/training/prepare_datasets.py`) supporting JSON/CSV, strict deduplication, and group-aware train/test splitting (by registrable domain for URLs and template family for text/payments) to guarantee zero data leakage.
  2. Implemented CPU-compatible model training pipeline (`ml/training/train.py`) with reproducible seeds, class weighting, comprehensive confusion matrix / precision / recall evaluation, and export of Python artifacts (`.joblib`) and compact JSON artifacts (`.json`) for browser inference.
  3. Implemented pure JavaScript offline inference engine (`extension/ml_inference.js`) executing character n-gram extraction (`char_wb`), TF-IDF weighting, L2 normalization, linear dot-product, Softmax probabilities, and top-contributing n-gram explainability.
  4. Verified Python vs. JavaScript mathematical parity (`ml/training/verify_parity.py`) with maximum divergence $\le 0.00005$ across all test cases.
  5. Enforced Production Activation Gate: Models requiring $\ge 1,000$ reviewed samples/class remain locked in audit/shadow mode (`disabled_insufficient_sample_size`), preventing premature activation.
  6. Enforced Severity Floor Invariant in `extension/rules.js`: ML predictions can NEVER downgrade an existing `HIGH` or `CRITICAL` deterministic rule finding.
  7. Added 14 automated tests across dataset validation, browser inference, and hybrid integration. All 120 tests pass. Dashboard production build verified.

### [UI-01] UI/UX Polish, Accessibility, Responsive Tables & Truthful Empty States
* **Severity:** Medium / User Experience & Accessibility
* **Status:** Resolved & Merged
* **Trigger:** Integration of `scamshield-ui-ux-fixed-source`.
* **Resolution:** 
  1. Updated `extension/popup.css`: Added compact-width handling, enhanced typography, focus rings, larger touch targets, reduced motion support (`prefers-reduced-motion`), and adaptive light-theme support while preserving the default dark command center styling.
  2. Updated `dashboard/src/styles.css`: Added light-theme CSS variable support, responsive horizontally scrollable data tables, responsive header/cards, and reduced motion queries.
  3. Updated `dashboard/src/components/Overview.tsx`: Removed fabricated `+12.4%` trends and placeholder flags. Replaced with truthful evidence-based metrics and clear empty states ("An empty history does not indicate that traffic is safe").
  4. Verified dashboard production build (`vite build` in 1.59s) and full test suite (103 passed, 0 failures, 0 cancellations).

### [AUDIT-C1] Sanitization of Distributable Release Packages & Workspace Hygiene
* **Severity:** High / Security Hygiene
* **Status:** Resolved & Verified
* **Trigger:** Audit of user-uploaded outer zip `scamshield-extension(7).zip` identified uncommitted `.env`, `.token_cache.json`, and `node_modules`.
* **Resolution:** 
  1. Updated root `.gitignore`, `mail-service/.gitignore`, and `dashboard/.gitignore` to strictly ignore all `.env*` (except `.env.example`), `node_modules`, and `**/.token_cache.json`.
  2. Deleted temporary runtime `.token_cache.json` from workspace.
  3. Hardened `scripts/package-source-release.js` with regex/substring exclusion for all token cache variants.
  4. Executed `npm run package:source` and binary-scanned `dist/scamshield-source-release-v2.0.0.zip` (106 files, 0 secrets, 0 `.env`, 0 `token_cache`, 0 `node_modules`).
  5. Advised human operator to rotate any test credentials present in `scamshield-extension(7).zip`.

### [AUDIT-C2] Dashboard Production Build & Platform-Agnostic Dependency Management
* **Severity:** High / Build Reproducibility
* **Status:** Resolved & Verified
* **Trigger:** Audit environment failed to build dashboard from pre-bundled `node_modules` due to missing `@rollup/rollup-linux-x64-gnu`.
* **Resolution:** 
  1. Verified `dashboard/package.json` optionalDependencies has `"@rollup/rollup-linux-x64-gnu": "^4.64.9"` matching Rollup version in `dashboard/package-lock.json`.
  2. Confirmed clean CI installation (`.github/workflows/ci.yml`) runs `npm --prefix dashboard ci` prior to `npm run build:dashboard` on clean multi-OS runners.
  3. Confirmed source release zip completely omits `node_modules/`, preventing cross-OS binary contamination.
  4. Verified local `npm run build:dashboard` passes cleanly (`vite v5.4.21 building for production... ✓ built in 1.57s`).

### [AUDIT-C3] Phase 4 SMTP Verification Test Determinism
* **Severity:** Medium / Test Reliability
* **Status:** Resolved & Verified
* **Trigger:** `tests/phase4_email_integrations.test.js` failed when running in an audit environment where live SMTP credentials or egress were absent.
* **Resolution:** 
  1. Separated SMTP tests into two distinct contracts:
     - `P4-04a`: Deterministic unit/contract test verifying configuration parsing, safe status reporting, and fail-closed error handling without requiring live SMTP egress.
     - `P4-04b`: Dedicated live SMTP network test that runs when `process.env.LIVE_SMTP_TEST === "true"` and cleanly skips otherwise via `{ skip: !isLiveSmtpConfigured }`.
  2. Enforced fail-closed invariant: failure never marks email as verified or reports a successful delivery.

### [AUDIT-C4] Phase 7 Regression Test Nested Import Bug
* **Severity:** Medium / Test Runner Failure
* **Status:** Resolved & Verified
* **Trigger:** `tests/phase7_ui_regression.test.js` imported `tests/token_encryption.test.js` for `encryptToken`/`decryptToken`, causing `node:test` to register nested subtests under `P7-05` which were cancelled.
* **Resolution:** 
  1. Extracted `encryptToken` and `decryptToken` into dedicated standalone helper `tests/helpers/crypto_helper.js` containing no `test(...)` blocks.
  2. Updated `tests/token_encryption.test.js` and `tests/phase7_ui_regression.test.js` to import from `./helpers/crypto_helper`.
  3. Running `npm test` now yields 0 cancelled tests and 100% clean passes.

### [AUDIT-C5] Mail-Service Package Test Self-Containment
* **Severity:** Medium / Test Isolation
* **Status:** Resolved & Verified
* **Trigger:** `mail-service/test/mail_service.test.js` failed in clean checkouts lacking a `.env` file because `TOKEN_ENCRYPTION_KEY` was missing for token cache encryption.
* **Resolution:** 
  1. Updated `mail-service/test/mail_service.test.js` to provide test-only mock configuration (`TOKEN_ENCRYPTION_KEY`, `MAIL_SERVICE_API_KEY`) and use an isolated temp file for `TOKEN_CACHE_FILE`.
  2. Added test explicitly asserting that missing encryption keys throw `CRITICAL_SECURITY_ERROR`, verifying fail-closed security.
  3. Added teardown cleaning up temporary files and restoring original environment.
  4. All 4 tests in `npm --prefix mail-service test` pass cleanly.

---

### [P8-01] Phase 8 Final Independent Release Audit
* **Severity:** Phase Gate / Release Milestone
* **Status:** Resolved & Verified
* **Resolution:** Completed remediations for all findings C1–C5 identified in Phase 8 static audit. All 106 automated tests pass (103 pass, 0 fail, 3 cleanly skipped live integration checks). Live Supabase RLS isolation verified against `https://twrdubnndhgbqlaeeabl.supabase.co`. Clean release artifacts produced in `dist/`.

### [P5-01] Rollup Native Module Platform Dependency & Reproducible Builds
* **Severity:** Medium
* **Status:** Resolved & Verified
* **Resolution:** Preserved lockfile integrity (`dashboard/package-lock.json`) with version alignment (`4.64.9`) between `rollup` and the Linux native binary declared under `optionalDependencies`. Added multi-OS GitHub Actions workflow (`.github/workflows/ci.yml`).

### [SEC-08] Atomic Verification Challenge Consumption
* **Severity:** High
* **Status:** Resolved & Verified
* **Resolution:** In `supabase/functions/verify-email-code/index.ts`, challenge consumption was made atomic using `.update({ consumed_at }).eq("id", challenge.id).is("consumed_at", null)`. Concurrent reuse of the same code is strictly rejected. Verified via `tests/phase4_email_integrations.test.js`.

### [SEC-09] Safe Handling of Email Dispatch Failures
* **Severity:** Medium
* **Status:** Resolved & Verified
* **Resolution:** In `supabase/functions/request-email-verification/index.ts`, if `sendTransactionalEmail` fails, the newly inserted challenge is invalidated immediately, and an explicit HTTP 502 error is returned.

### [P4-01] Phase 4 Mail Service & Token Lifecycle Hardening
* **Severity:** Medium
* **Status:** Resolved & Verified
* **Resolution:** Implemented `/oauth/refresh-token`, `/oauth/disconnect`, rotated refresh token persistence, bounded retry on token expiration in `/oauth/sync-mailbox`, and live SMTP connection verification.

### [P2-01] Phase 2 Live Supabase Verification Gate
* **Severity:** High (Phase Gate)
* **Status:** Resolved & Verified against Live Database
* **Resolution:** Executed `tests/supabase_phase2_live.test.js` against live project `https://twrdubnndhgbqlaeeabl.supabase.co` with two confirmed test accounts (`user.alpha.test@gmail.com` and `user.beta.test@gmail.com`). 
* **Verified Evidence:**
  - `scan_history`: User B cannot read or delete User A's scan (0 rows returned).
  - `scam_indicators`: User B cannot read User A's scan indicators, and User B cannot insert an indicator referencing User A's `scan_id` (denied by parent scan ownership check).
  - `payment_scan_results`: User B cannot read User A's payment scans.
  - Zero-Access Tables: Authenticated clients receive 0 rows from `connected_mailbox_tokens`, `oauth_pending_transactions`, `email_verification_challenges`, and `payment_provider_events` (`USING (false)` policy enforced).


---

## Issue 13: Hybrid Threat Classification Label Mapping Mismatch
- **Status:** RESOLVED
- **Root Cause:** In `extension/rules.js`, the ML threat decision logic used a single hardcoded set `Set(["phishing", "malicious", "scam", "fraudulent payment request", "suspicious"])`. This caused:
  1. Payment models predicting `fraudulent` (the actual trained class label) were evaluated against `"fraudulent payment request"` and accidentally treated as legitimate.
  2. Text/Email models predicting `spam` were completely omitted from the threat set and treated as non-threats (`SAFE`).
- **Impact:** Critical payment fraud and spam threats failed to trigger hybrid risk scoring.
- **Resolution:** Implemented explicit task-specific threat mapping `TASK_THREAT_CONFIG` in `extension/rules.js` for `url`, `text_email`, and `payment` tasks with appropriate severity and score ceilings. Preserved the HIGH/CRITICAL deterministic rule severity floor.

---

## Issue 14: Model Loading Gaps Across Separate Service-Worker and Popup Contexts
- **Status:** RESOLVED
- **Root Cause:** `extension/background.js` preloaded only `url` and `text_email` models, completely omitting the `payment` model. Furthermore, `extension/popup.js` displayed static text declaring ML active even when model loads failed.
- **Impact:** Payment inference was impossible in the background service worker, and the UI displayed misleading status messages.
- **Resolution:** Added all three models (`url`, `text_email`, and `payment`) to `background.js` preloading via `chrome.runtime.getURL`. Added model status tracking (`getModelStatus`, `getAllModelStatuses`) to `extension/ml_inference.js` with semantic version validation. Replaced static text in `popup.html` / `popup.js` with an active runtime status grid showing individual model load status, versions, offline availability, and last sync timestamp.

---

## Issue 15: Public Suffix List Domain Grouping & Multi-Part ccTLD Data Leakage
- **Status:** RESOLVED
- **Root Cause:** Simplistic domain grouping (`parts[-2:]`) collapsed multi-part ccTLDs (`example.co.uk`, `subdomain.example.co.in`, `example.com.au`) into generic suffixes (`co.uk`, `co.in`, `com.au`), causing cross-domain training and test leakage.
- **Impact:** Violates zero-leakage requirements when training and evaluating URL phishing models.
- **Resolution:** Implemented RFC 6265 Public Suffix List-aware domain extraction in `ml/training/prepare_datasets.py` handling ccTLDs (`.co.uk`, `.com.au`, `.co.in`), IPv4/IPv6 literals, and documented single-label fallbacks. Verified with dedicated test cases.

---

## Issue 16: Hardcoded Production Gate Bypass & Report Inconsistencies
- **Status:** RESOLVED
- **Root Cause:** `evaluate_production_gate` in `ml/training/train.py` was hardcoded to `passed = False`. Additionally, dataset manifests, model manifests, evaluation reports, and `MODEL_CARD.md` were generated out of step, creating conflicting metrics.
- **Impact:** Inability to audit candidate models against concrete thresholds, and documentation discrepancies.
- **Resolution:** Built a multifaceted dynamic production gate checking 8 criteria: human-reviewed sample counts ($\ge 1,000$), macro F1 ($\ge 0.90$), macro precision ($\ge 0.90$), false positive rate ($\le 0.01$), accuracy ($\ge 0.90$), zero-leakage split verification, review queue clearance, and security sign-off. Automated synchronized regeneration of `model_manifest.json`, `dataset_manifest.json`, `ml/reports/`, and `ml/MODEL_CARD.md`.
