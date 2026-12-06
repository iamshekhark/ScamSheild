# ScamShield Phase 9.5 — Independent Split Integrity & Leakage Matrix

**Model Audited:** `url-model-v3.2.0-shadow` (Read-Only)

## 1. Registrable-Domain Leakage Matrix

| Split A | Split B | Domain Overlap Count | Overlapping Domain(s) | Cause |
|---|---|---:|---|---|
| `train` (`8,644` + `32` shared) | `cal` (`1,735` + `8` shared) | **1** | `tailwindcss.com` | `tailwindcss.com` existed in `train_idx` (Tranco) and was appended to `sh_cal` (`shared_hosting_dataset.csv` 20% tail). |
| `train` | `test` (`1,957`) | **1** | `framer.website` | `shared_hosting_dataset.csv` added `framer.website` legit tenants to `train`, while `test_idx` had `signincorrect.framer.website/` (both mapped to `registrable_domain = framer.website`). |
| `cal` | `test` (`1,957`) | **0** | None | Clean. |
| `train \| cal` | `fx17` (`17` fixtures) | **0** | None | Clean at `registrable_domain` level (provider suffixes `vercel.app`, `github.io`, `netlify.app`, `pages.dev` overlap as hosting clusters). |
| `train \| cal` | `paas16` (`16` eval) | **2** | `netlify.app`, `framer.website` | `netlify.app` and `framer.website` were not in `PUBLIC_SUFFIXES`, so distinct tenants shared the same `registrable_domain` string. |

## 2. Hosting-Cluster & Indirect Feedback Findings
1. **PaaS Cluster Overlap:** `pages.dev` (`131` train / `24` cal / `22` test), `github.io` (`36` / `5` / `4`), and `vercel.app` (`21` / `6` / `2`) appear across splits because multi-tenant PaaS suffixes host unrelated tenants.
2. **Indirect Test-Set Feedback:** Phase 9.1 inspected the 5 FNs of `v3.0.0-shadow` on `test_idx` and used those findings to design `features_v3_1.py` and `features_v3_2.py`, then re-evaluated on the same `test_idx`. Future validation requires a **brand-new untouched holdout** never inspected during feature design.
3. **Near-Duplicate Multi-Scheme URLs:** `test_idx` contains `http://` and `https://` variants of the same host (e.g., `http://www.ra-krxu.vercel.app/` and `https://ra-krxu.vercel.app/`).
