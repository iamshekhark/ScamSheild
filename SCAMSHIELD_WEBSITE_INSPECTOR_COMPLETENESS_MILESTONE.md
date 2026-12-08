# ScamShield — Website Inspector Completeness & Coverage Consistency Milestone

**Milestone Name:** Website Inspector Completeness & Coverage Consistency Freeze  
**Date:** 2026-12-08  
**Git Branch:** `main` (head commit `1364ba6` — local uncommitted milestone; no commit or push performed)  
**Scope:** Local-only milestone freeze for independent static HTML vs. overall inspection completeness reporting, per-dimension coverage mapping, and plain-language summary consistency.

---

## 1. Purpose and Scope
This milestone separates **static HTML inspection completeness** (`COMPLETE` | `PARTIAL` | `FAILED`) from **overall inspection completeness** (`COMPLETE` | `PARTIAL` | `FAILED`), maps per-dimension API statuses faithfully into the dashboard's `Checks Completed vs. Not Inspected` breakdown, separates static URL/domain analysis from threat-intelligence lookup, qualifies empty form/field summaries by inspected scope, and removes duplicated semicolon punctuation (`".; "`) from plain-language limitation summaries.

All detection rules, risk scores, thresholds, verdict logic, Supabase Edge Functions, database schemas/migrations, and ML model active states remain **unchanged**.

---

## 2. Exact Files Changed / Added in This Fix
- [WebsiteInspector.tsx](file:///c:/vs%20code/scamshield-extension/dashboard/src/components/WebsiteInspector.tsx)
- [evidence_engine.py](file:///c:/vs%20code/scamshield-extension/website_intelligence/evidence_engine.py)
- [test_completeness_reporting_audit.py](file:///c:/vs%20code/scamshield-extension/website_intelligence/tests/test_completeness_reporting_audit.py)
- [website_inspector_coverage_consistency.test.js](file:///c:/vs%20code/scamshield-extension/tests/website_inspector_coverage_consistency.test.js)

*(Supporting milestone artifacts in the working tree also include `website_intelligence/` and the Phase 0–17 documentation reports.)*

---

## 3. API-to-Dashboard Dimension Status Mappings
`adaptIntelligenceToReport()` passes `intel.inspection.dimension_statuses`, `intel.website.redirects`, and `intel.threat_intelligence.status` to `buildInspectionCoverageBreakdown()`, which maps per-dimension statuses as follows when `dimension_statuses` is present (falling back to the legacy 6-row logic for older payloads):

| API Dimension / Source | API Value | Dashboard Coverage Row | Dashboard Display Status |
|---|---|---|---|
| `website_reachability` | `COMPLETED` / `PARTIAL` / `FAILED` | `Website reachability` | `Completed` / `Partial` / `Failed` |
| `website.is_https` | `boolean` | `HTTPS status` | `Completed` (or `Not inspected` / `Failed`) |
| `redirect_handling` | `COMPLETED` / `NOT_INSPECTED` / `FAILED` | `Redirect handling` | `Completed` / `Not inspected` / `Failed` |
| `website.registrable_domain` | present | `Static URL and domain analysis` | `Completed` (or `Not inspected` / `Failed`) |
| `threat_intelligence` | `COMPLETED` (no match) / `COMPLETED` (match) / `UNAVAILABLE` / `NOT_INSPECTED` | `Threat-intelligence lookup` | `No known threat match` / `Completed` / `Unavailable` / `Not inspected` |
| `static_html_analysis` | `COMPLETED` / `PARTIAL` / `FAILED` | `Static HTML analysis` | `Completed` / `Partial` / `Failed` |
| `forms_and_destinations` | `COMPLETED` / `PARTIAL` / `NOT_INSPECTED` | `Forms and submission destinations` | `Completed` / `Partial` / `Not inspected` |
| `dynamic_javascript` | `COMPLETED` / `UNAVAILABLE` / `NOT_ENABLED` / `NOT_SUPPORTED` | `Dynamic JavaScript-rendered content` | `Completed` / `Unavailable` / `Not inspected` / `Not applicable` |

---

## 4. IRCTC Verification Results (`https://www.irctc.co.in/nget/train-search`, `include_dynamic: true`)
- **Static HTML:** `COMPLETE` (`static_html_analysis: COMPLETED` → `Completed`)
- **Overall inspection:** `PARTIAL`
- **Threat intelligence:** `NOT_INSPECTED` (`threat_intelligence.status: "not_checked"` → `Not inspected`)
- **Dynamic JavaScript:** `UNAVAILABLE` (`dynamic_javascript: UNAVAILABLE` → `Unavailable`)
- **Redirect handling:** `COMPLETED` → `Completed`
- **Plain-language `what_could_not_be_verified`:** `"Dynamic JavaScript-rendered content was not inspected. Threat-intelligence database lookup was not performed."`

---

## 5. Exact Test & Build Results
- **Python (`pytest website_intelligence/tests ml/tests -q`):** **122 passed**, 0 failed (19.73s)
- **Dashboard build (`npm run build:dashboard`):** **Passed** (`tsc && vite build`, 144 modules)
- **`npm run check`:** **Passed**
- **Node (`npm test`):** **451 passed**, **0 failed**, **6 skipped** (457 total)
- **`git diff --check`:** **Passed** (exited with code 0)

---

## 6. Known Limitations & Disclaimers
- **Dynamic JavaScript-rendered content is not inspected** (`playwright` is not installed in the local Python environment, so dynamic inspection falls back to static HTML and reports `UNAVAILABLE`).
- **Threat-intelligence lookup was not performed in the verified local run** (the local FastAPI service has no live `threat_intel_lookup` database connection configured, so it reports `not_checked` / `NOT_INSPECTED`).
- **Six Node tests were skipped** because they depend on live Supabase/environment configuration (`Phase 2 RLS` and environment-gated live tests).
- **Important:** These verification results validate local reporting, completeness separation, and regression behavior on the tested fixtures and IRCTC static response; **they do not establish universal website safety or real-world detection accuracy.**
