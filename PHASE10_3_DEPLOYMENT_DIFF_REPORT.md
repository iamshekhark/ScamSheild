# Phase 10.3 — Deployment Diff Report (`inspect-website`)

## 1. Hosted Function State (`twrdubnndhgbqlaeeabl`)
Inspected via `npx supabase functions list --project-ref twrdubnndhgbqlaeeabl` (read-only):
- **Slug / Name:** `inspect-website`
- **Function ID:** `222fdf5b-db77-4e6d-8fd5-544ae1eb7efa`
- **Status:** `ACTIVE`
- **Deployed Version:** `15`
- **Updated At:** `1796223875116`
- **Verify JWT:** `true`
- **Import Map:** `false`
- **Entrypoint:** `file:///tmp/user_fn_twrdubnndhgbqlaeeabl_222fdf5b-db77-4e6d-8fd5-544ae1eb7efa_15/source/supabase/functions/inspect-website/index.ts`
- **Hosted `ezbr_sha256`:** `78c32260de97d4dc3094522f699fe682799b9df5e98f99dd3c052e4f389fa152`

## 2. Local vs. Prior Baseline Diff (`supabase/functions/inspect-website/index.ts`)
`git diff --stat supabase/functions/inspect-website/index.ts` reports:
- `1 file changed, 64 insertions(+), 7 deletions(-)`

### Detailed Changes & Impact

1. **`InspectorVerdict` Union Update**
   - Added `"UNVERIFIED_INCOMPLETE"` to `InspectorVerdict`.
   - **Impact:** Allows the Edge Function to distinguish incomplete/challenged inspections from verified `"SAFE SIGNALS DETECTED"`.

2. **Fail-Closed DNS Validation (`assertSafeTarget`)**
   - Catches non-`Blocked DNS` errors and throws `"DNS resolution failed for target host; inspection failed closed without exposing internal details."`
   - Adds explicit check `if (resolvedIps.length === 0)` throwing `"DNS resolution returned no routable addresses; inspection failed closed."`
   - **Impact:** Prevents DNS lookup failures or empty DNS responses from proceeding to fetch or producing a misleading low-risk verdict.

3. **Enhanced Metadata & SPA Shell Extraction (`parseUntrustedHtml` & `assessInspectionCompleteness`)**
   - Extracts `metaDescription`, `ogTitle` (fallback for `title`), `noscriptText`, and `spaShellDetected`.
   - Updates `assessInspectionCompleteness` when `bodyText.length < 40` to report a specific SPA shell reason when `#root`, `#app`, `#react-root`, `#__next`, `data-reactroot`, `__NEXT_DATA__`, `ng-version`, or `<script src=...>` is detected.
   - **Impact:** Improves diagnostic clarity on client-rendered SPAs without altering deterministic threat rules.

4. **Redirect-Destination Threat Intelligence Lookup**
   - Extracts `finalDomain = getRegistrableDomain(finalHost)` from `fetched.finalUrl` and checks `Array.from(new Set([urlIntel.normalizedDomain, finalDomain].filter(Boolean)))` against `threat_intelligence`.
   - Labels matches on the redirect destination as `"Redirect destination (<td >) matched verified threat intelligence (<source>)"`.
   - **Impact:** Closes a gap where an initial benign/redirector domain could hide a known malicious final destination.

5. **Completeness Gating Before Final Verdict**
   - Evaluates `assessInspectionCompleteness(...)` before finalizing `verdict`:
     ```ts
     let verdict = mapScoreToVerdict(hybrid.finalScore);
     if ((completeness.state === "incomplete" || completeness.state === "failed") && hybrid.finalScore <= 20) {
       verdict = "UNVERIFIED_INCOMPLETE";
     }
     ```
   - Updates response `note` when `verdict === "UNVERIFIED_INCOMPLETE"` to `"Inspection incomplete; insufficient evidence is not proof of maliciousness or safety."`
   - **Impact:** Incomplete or failed low-score inspections never return `"SAFE SIGNALS DETECTED"`, while `hybrid.finalScore` remains unmodified.

## 3. Supabase Project & Migration State
- `npx supabase migration list --linked` confirms all 10 local migrations (`20261018000000` through `20261202000000`) are already applied on remote `twrdubnndhgbqlaeeabl`.
- **Zero migrations** are required for this deployment.
