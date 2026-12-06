# ScamShield — Shadow Dashboard Retrieval Repair

**Date:** 2026-11-26  
**Target:** `dashboard/src/components/ShadowEvaluation.tsx`

---

## 1. Fixes Implemented

1. **Explicit Session & State Handling:** Uses `getVerifiedCloudSession()` and separates `loadState` into `"loading"`, `"ready"`, `"empty"`, `"schema_missing"` (`PGRST205`/`42P01`), `"rls_denied"` (`42501`), `"auth_required"`, `"staging_unconfigured"`, and `"error"` — never converting a failed query into an empty `[]`.
2. **Pagination:** Added `SHADOW_PAGE_SIZE = 50`, `.select("*", { count: "exact" }).range(from, to)`, and Prev/Next pagination controls.
3. **Environment Separation:** Displays active `env: <local|staging|production>` badge and never falls back from `staging` to `production`.
