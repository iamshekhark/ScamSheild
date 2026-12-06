# Phase 10.9 — Completeness & Verdict Matrix

Distinguishes **Hosted Live Observations** (v17 on `twrdubnndhgbqlaeeabl`) from **Source-Level / Synthetic Analysis** (`inspect-website/index.ts` lines 379–580, 844–865).

| Case | Cause | `state` | `response_truncated` | `static_html_analysis_complete` | `dynamic_content_inspected` | `risk_score` | Expected Under Fail-Closed Policy | Actual v17 Verdict | Could UI Mislead as Safe? | Source |
|------|-------|---------|----------------------|----------------------------------|-----------------------------|--------------|-----------------------------------|--------------------|-----------------------------|--------|
| 1 | Static HTML (`>= 200` chars, `< 512 KB`, clean) | `complete` | `false` | `true` | `false` | `0` | `SAFE SIGNALS DETECTED` (static) + dynamic disclosure | `SAFE SIGNALS DETECTED` | Low (static complete, dynamic disclosed) | Source-level |
| 2 | Short readable static HTML (`example.com`, `< 200` chars, `!truncated`) | `partial` | `false` | `false` | `false` | `0` | Neutral / non-green if `static_html_analysis_complete=false` | `SAFE SIGNALS DETECTED` (green `#10b981`) | **Yes** (green pill alongside `PARTIAL`) | **Hosted live** (`10.8B-A`) |
| 3 | Thin JS shell (`40 <= len < 200`, `<script src=...>`, `!truncated`) | `partial` | `false` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `SAFE SIGNALS DETECTED` (green `#10b981`) | **Yes** (green pill despite uninspected JS) | Source-level |
| 4 | Oversized HTML (`> 512 KB`, e.g., >772 KB form) | `partial` | `true` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) | No | Source-level / Local synthetic |
| 5 | Thin JS SPA shell (`< 40` chars) | `incomplete` | `false` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) | No | Source-level |
| 6 | CAPTCHA / anti-bot / Cloudflare challenge | `incomplete` | `false` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) | No | Source-level |
| 7 | Redirect interstitial (`meta refresh` / `redirecting`, `< 150` chars) | `incomplete` | `false` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) | No | Source-level |
| 8 | HTTP error (`401`, `403`, `429`, `5xx`) | `incomplete` | `false` | `false` | `false` | `0` | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) | No | Source-level |
| 9 | Fetch / DNS / timeout failure | `failed` | `false` | `false` | `false` | `null` | `UNABLE TO INSPECT` | `UNABLE TO INSPECT` (slate `#64748b`) | No | Source-level |
| 10 | Any incomplete/partial state WITH strong threat (`score > 20`, e.g., `85`) | `incomplete` / `partial` | `true`/`false` | `false` | `false` | `85` | `CRITICAL RISK` (preserved) | `CRITICAL RISK` | No | Source-level |
