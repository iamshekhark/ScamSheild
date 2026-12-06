# ScamShield Phase 9.5 — False Negative Investigation (`v3.2.0-shadow`)

At the registrable-domain level (`n = 365` malicious domains in `test_idx`), `url-model-v3.2.0-shadow` produced **2** false-negative domains (`domain_fnr = 2 / 365 = 0.5479%`):

## 1. Domain `framer.website`
- **URL:** `https://signincorrect.framer.website/` (no query parameters)
- **Ground-Truth Source:** `openphish_feed` (`2026-10-31`)
- **Hosting Provider:** `framer.website` (multi-tenant PaaS)
- **Model Probability / Threshold:** `0.3743` / `0.50` (falls in `0.15–0.50` uncertain band)
- **Deterministic Rules (`analyzeUrl`):** `[]` (no rule triggers)
- **Threat-Intel & DOM Status:** Not checked in URL-only mode (`inspection_completeness: "incomplete"` in `evidence_fusion.py`).
- **URL-Only Feasibility:** Limited — bare-root `/` HTTPS URL on a legitimate PaaS requires DOM/content inspection or threat-intel feed corroboration to avoid false-positiving benign Framer sites.

## 2. Domain `seuapoioempresarial.com`
- **URL:** `https://caixa.seuapoioempresarial.com/` (no query parameters)
- **Ground-Truth Source:** `openphish_feed` (`2026-10-31`)
- **Hosting Provider:** Custom `.com` domain (`seuapoioempresarial.com`)
- **Model Probability / Threshold:** `0.0170` / `0.50`
- **Deterministic Rules (`analyzeUrl`):** `[]` (`caixa` not in extension `BRANDS` list)
- **Threat-Intel & DOM Status:** Not checked in URL-only mode (`inspection_completeness: "partial"`).
- **URL-Only Feasibility:** Low without international brand/DOM context — looks structurally identical to a legitimate corporate subdomain unless `caixa` brand-mismatch or DOM login-form inspection runs.

*(Note: `gdmaoka.com` and `ra-krxu.vercel.app` had `5` and `1` `http://` URLs in `test_idx` scoring `0.9973–0.9991`, so their domain-level `max(prob) >= 0.50` passed.)*
