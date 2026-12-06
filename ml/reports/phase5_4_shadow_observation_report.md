# ScamShield Phase 5.4 — Shadow Observation Report

**Date:** 2026-11-26  
**Schema Version:** `shadow-obs-v1.0.0`  
**Implementation:** `ml/website_model/shadow_pipeline.py`, `supabase/functions/inspect-website/index.ts`, `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql`

---

## 1. Shadow Execution Architecture

- **Identical Evidence Input:** `run_shadow_observation(evidence)` evaluates `url-model-v1.0.0`, `website-content-model-v1.1.0`, and `website-content-model-v1.2.0` on the exact same redacted inspection evidence (`privacy_safe_url`, `title`, `body_text`, DOM form/download/redirect/HTTPS flags) so differences reflect model behaviour rather than divergent fetches.
- **Explicit Unavailability:** If an artifact is missing or fails to load (or in the Deno Edge runtime where Python joblib artifacts are offline), `"status": "unavailable"` is recorded rather than fabricating predictions.
- **Strict Production Isolation:** In `inspect-website/index.ts`, shadow logging runs in a `try { ... } catch {}` block *after* `verdict` and `hybrid.finalScore` are finalized, never alters user-facing responses, and never triggers blocking or warnings.

---

## 2. Schema Coverage (`shadow-obs-v1.0.0`)

Every observation record stores: `observation_id`, `inspection_id`, `user_id`, `timestamp`, `schema_version`, `privacy_safe_url`, `registrable_domain`, `production_verdict`, `production_score`, `deterministic_rule_ids`, `reputation_output`, `url_model_output`, `website_v1_1_output`, `website_v1_2_output`, `disagreement_category`, `inspection_completeness`, `page_extraction_status`, `html_dom_extraction_status`, `redirect_count`, `model_latency_ms`, `inspection_latency_ms`, `evidence_provenance`, and redacted `error_info`.
