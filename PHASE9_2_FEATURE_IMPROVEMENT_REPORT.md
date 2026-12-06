# ScamShield Phase 9.2 — Feature & Evidence Fusion Improvement Report

## 1. URL Feature Improvements (`ml/phase9/features_v3_1.py`)
Extended `Phase9UrlFeaturizer` (`22` -> `27` structured features + query-stripped `char_wb` TF-IDF):
- `intl_brand_in_subdomain`: Detects international banking/logistics/crypto brands (`caixa`, `santander`, `bradesco`, `itau`, `chase`, `wellsfargo`, `hsbc`, `binance`, `coinbase`, `dhl`, etc.) in subdomains outside the registrable label.
- `suspicious_sub_hit`: Detects credential-lure tokens (`signin`, `signincorrect`, `verify`, `kyc`, `auth`, etc.) in subdomains.
- `paas_suspicious_sub` & `paas_random_hyphen`: Interaction features combining multi-tenant PaaS context with suspicious subdomain tokens or short random-hyphenated labels (`^[a-z]{1,4}-[a-z0-9]{3,6}$`) — **never** penalizing PaaS hosting alone.
- `has_external_redirect_param`: Flags `next=http...`, `redirect=http...`, `url=http...`.

## 2. Evidence Fusion & Incomplete-Inspection Guard (`ml/phase9/evidence_fusion.py`)
- Strictly separates `model_prediction`, `rule_evidence`, `threat_intel_evidence`, `inspection_completeness`, and `final_risk_score`.
- Uncertain URL-only evaluations (`0.15 <= prob < 0.50`) or uninspected multi-tenant PaaS sites return `inspection_completeness: "incomplete"`, `trigger_additional_inspection: true`, and `final_verdict: "UNVERIFIED_INCOMPLETE"` (never `SAFE` and never auto-escalated to `CRITICAL`).
- DOM external credential forms (`HIGH`, score `75`) or threat-intel hits (`90`) fuse cleanly without conflating hosting providers with attackers.
