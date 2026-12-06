# ScamShield Phase 9.4 — PaaS Independent Validation

**Source:** `ml/reports/phase9_4_audit_data.json`

## 1. Real-World Sample Availability (Offline Sandbox)
- **Held-out Legitimate PaaS URLs (`new_independent_paas_eval.csv`):** `10` (`< 100` target).
- **Real Malicious PaaS URLs in Untouched Test (`test_idx`):** `30` (`< 100` target; `pages.dev: 22`, `github.io: 4`, `vercel.app: 2`, `framer.website: 1`, `web.app: 1`).
- **Note:** Because this environment has no live crawling and synthetic fixtures are never counted as real-world evidence, the `>= 100` real legitimate & malicious PaaS sample target is **not met** (`INCONCLUSIVE` at scale).

## 2. Observed Real Malicious PaaS Detection (`n = 30` in `test_idx`)
| Provider | `n` | `v2.0.0` FN | `v3.0.0` FN | `v3.1.0` FN | `v3.2.0-shadow` FN |
|---|---:|---:|---:|---:|---:|
| `pages.dev` | 22 | 0 | 0 | 0 | **0** |
| `github.io` | 4 | 0 | 0 | 0 | **0** |
| `web.app` | 1 | 0 | 0 | 0 | **0** |
| `vercel.app` | 2 | 0 | 1 | 0 | 1 (`ra-krxu.vercel.app/`) |
| `framer.website` | 1 | 0 | 1 | 1 | 1 (`signincorrect.framer.website/`) |
