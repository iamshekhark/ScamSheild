# Phase 10.2 — URL-Only Behavior Report

## Audit Question
Audit the Phase 10.1 rule in `ml/phase9/evidence_fusion.py`:

`dom_inspected === False` → `completeness = "incomplete"`

Determine how this affects URL-only analysis vs. full website inspection, and whether Chrome extension URL-only scanning is impacted.

## Findings

### 1. Scope of `evidence_fusion.py`
- The rule `not dom_inspected` → `completeness = "incomplete"` lives exclusively in `ml/phase9/evidence_fusion.py` (Python shadow evidence-fusion pipeline).
- When `dom_inspected` is `False` (for both PaaS and non-PaaS URLs), `evidence_fusion.py` sets `completeness = "incomplete"` and gates `final_verdict` to `"UNVERIFIED_INCOMPLETE"` instead of allowing an unverified `"SAFE"` verdict.

### 2. Preservation of URL-Only Model Outputs
- In `ml/phase9/evidence_fusion.py`, `url_model_prediction.label` (`"legitimate"`, `"uncertain"`, `"malicious"`) and `final_risk_score = 0` are preserved.
- URL-only analysis is therefore not discarded or inflated: the independent URL model label and risk score remain intact, while the *fused website verdict* refuses to assert `"SAFE"` without DOM inspection evidence.

### 3. Chrome Extension URL Analysis Unaffected
- The Chrome extension's `extension/rules.js` (`ScamEngine.scanUrl`) is completely unaffected by the `evidence_fusion.py` change.
- Real-time URL scanning in the extension continues to operate independently without returning `UNVERIFIED_INCOMPLETE` blocks on normal URL-only heuristic checks.

### 4. Controlled 22-Case Matrix Verification
- In the Phase 10.1 vs. Phase 10.0 controlled 22-case matrix for `evidence_fusion.py`:
  - `incomplete_marked_safe` dropped from `4/5` to `0/5`.
  - `fusion` metrics: `TP=9, FP=0, TN=8, FN=0`.

## Conclusion
The `dom_inspected === False` → `completeness = "incomplete"` rule is safe and correctly scoped: it prevents URL-only shadow fusion from falsely claiming a website is `SAFE` when DOM inspection did not occur, preserves `url_model_prediction.label` and `final_risk_score`, and leaves `extension/rules.js` (`ScamEngine.scanUrl`) untouched.
