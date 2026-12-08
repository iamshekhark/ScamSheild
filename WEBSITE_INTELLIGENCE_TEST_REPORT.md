# Website Intelligence Test Report

**Date:** 2026-12-08

## 1. Python Test Suites (`pytest website_intelligence/tests ml/tests -q`)
- **Total:** **112 passed**, 0 failed (22.88s)
  - `website_intelligence/tests/test_stage2_fetcher_and_forms.py`: 42 passed (SSRF, DNS rebinding, redirect loops, truncation, 10 completeness states, form/input/label/fieldset/select/textarea/orphan extraction, secret redaction)
  - `website_intelligence/tests/test_stage3_classifier_and_destinations.py`: 9 passed (13 field categories, generic `code` disambiguation, PSL multi-part ccTLDs, 7 destination classifications, threat-intel callback)
  - `website_intelligence/tests/test_stage4_evidence_and_api.py`: 6 passed (synthetic phishing & legitimate fixtures, negation guard, FastAPI `/health` and `/v1/inspect`)
  - `website_intelligence/tests/test_stage6_7_dynamic_iframe_js.py`: 4 passed (cross-origin iframe, static JS analysis, browser SSRF validator, dynamic SPA hydration)
  - `website_intelligence/tests/test_stage8_9_linked_perf_security.py`: 4 passed (bounded same-site linked-page discovery, SSRF revalidation, <500ms pipeline latency, secret redaction)
  - `ml/tests/`: 47 passed (zero ML pipeline regressions)

## 2. Node.js & Dashboard Regression Suites
- `npm run check`: **Passed** (all 8 extension JS files)
- `npm run build:dashboard`: **Passed** (`tsc && vite build`, 144 modules transformed in 3.63s)
- `npm test`: **455 tests** — **449 passed**, **0 failed**, **6 skipped** (live Supabase/env-dependent tests)

## 3. Scope Note
All Website Intelligence HTTP and browser tests used `httpx.MockTransport`, synthetic HTML fixtures, and injected resolvers/runners; they validate deterministic logic and security boundaries rather than live internet accuracy.
