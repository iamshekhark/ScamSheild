# Phase 10.18 — Website Inspector False-Negative Audit (`https://new17.hdhub4u.cl/?utm=gs`)

## Scope & Read-Only Confirmation
**READ-ONLY investigation.** No source code, tests, hosted Edge Functions (`inspect-website` v18), database schemas, migrations, secrets, or configurations were modified. No files were downloaded or executed from the target site.

---

## 1. Live Reproduction Capture (`inspect-website` v18 via `http://localhost:5173/`)
Submitted `https://new17.hdhub4u.cl/?utm=gs` through the authenticated Website Inspector:
- **`status`:** `"completed"`
- **`verdict`:** `"SAFE SIGNALS DETECTED"`
- **`risk_score`:** `0` (`detection_confidence: null`, `confidence_level: "unavailable"`)
- **`inspection_completeness`:** `"complete"` (`response_truncated: false`, `response_fetch_complete: true`, `static_html_analysis_complete: true`, `dynamic_content_inspected: false`)
- **`domain_info`:** `domain: "new17.hdhub4u.cl"`, `is_official_brand: false`, `http_status: 200`, `is_https: true`
- **`redirects`:** `[]`
- **Sections (A–F):**
  - `url_domain`: `0` (`[]`)
  - `website_content`: `0` (`[]`)
  - `login_forms`: `0` (`[]`)
  - `payment`: `0` (`[]`)
  - **`behaviour`: `1` — `EXECUTABLE_DOWNLOAD_LINK` (`severity: "high"`, `confidence: "85%"`, `source: "html_inspector"`, `"HTML references executable/installer files (.exe/.apk/.msi)."`)**
  - `ai_analysis`: `1` — `AI_UNAVAILABLE_FALLBACK` (`severity: "info"`, `evidence: "rules_only"`)
- **UI Coverage Display:** `Website reachability: Completed`, `HTTPS status: Completed`, `Redirect handling: Completed`, `Static URL and threat-intelligence checks: Not confirmed`, `Static HTML analysis: Completed`, `Dynamic JavaScript-rendered content: Not inspected`.

---

## 2. Pipeline Trace & Why `risk_score` Was `0`
1. **URL Normalization & Domain Extraction (`supabase/functions/_shared/detectionEngine.ts:201-265`):** `new17.hdhub4u.cl` is HTTPS, not an IP/private/reserved host, has no userinfo spoofing, and is not an official brand (`is_official_brand: false`). `urlIntel.indicators` = `[]`.
2. **Threat-Intelligence Lookup (`supabase/functions/inspect-website/index.ts:832-847`):** Queried `threat_intelligence` for `new17.hdhub4u.cl`; no match was found.
3. **Static HTML Parsing (`inspect-website/index.ts:326-385`):**
   - `parseUntrustedHtml` matched `hasDownloadLink = true` (`/\.(?:exe|apk|msi|bat|scr)\b/i.test(html)`).
   - It did **not** find password/OTP/card inputs, external form actions, or UPI IDs.
   - It does **not** extract `<iframe>` elements, external `<script src=...>` hosts, or general external `<a href=...>` ad/redirect links, and does **not** execute dynamic JavaScript.
4. **Scoring vs. Section Mismatch (`inspect-website/index.ts:820-832` vs. `sections.behaviour`):**
   - **`sections.behaviour`** unconditionally emits `EXECUTABLE_DOWNLOAD_LINK` with **`severity: "high"`** whenever `parsed.hasDownloadLink` is `true`.
   - **`indicators`** (which feeds `calculateDeterministicScore` → `risk_score`) only adds `SUSPICIOUS_EXECUTABLE_DOWNLOAD` if `(hasSocialEngDownloadContext || !isHttps || urlIntel.indicators.length > 0)`.
   - Because the page was HTTPS with no `urlIntel` indicators and none of the specific fake-antivirus strings (`device is infected`, `zeus trojan`, `anydesk`, etc.), `indicators` remained `[]` → `ruleScore = 0` → `hybrid.finalScore = 0` → `verdict = "SAFE SIGNALS DETECTED"` — **contradicting the `HIGH` severity `EXECUTABLE_DOWNLOAD_LINK` finding in `sections.behaviour`**.

---

## 3. Reporting Inconsistency (`SAFE SIGNALS DETECTED` + `Not confirmed`)
- On hosted `inspect-website` v18, `threat_intel_status` is not emitted (it was implemented locally in Phase 10.17 and not yet deployed) and `threat_intelligence` query errors are not surfaced.
- Consequently, `WebsiteInspector.tsx` displays `Static URL and threat-intelligence checks: Not confirmed` alongside `SAFE SIGNALS DETECTED`. In v18, an unavailable `threat_intelligence` query would still allow `SAFE SIGNALS DETECTED` (addressed locally in Phase 10.17 via `threat_intel_status === "unavailable"` → `UNVERIFIED_INCOMPLETE`).

---

## 4. Controlled Fixture Tests (Read-Only)
1. **Local HTML Parser Checks (`node -e`):**
   - `benign_static`: `hasDl=false, hasIframe=false, extForms=[]`
   - `download_link` (`.apk` link): `hasDl=true`
   - `deceptive_ext_link` (external `<a href>` without executable ext): `hasDl=false, hasIframe=false, extForms=[]` (not flagged)
   - `suspicious_iframe` (`<iframe src=...>`): `hasIframe=true` (detected by test helper, **not** inspected by `parseUntrustedHtml`)
   - `ext_form_action`: `extForms=["collect.evil.example"]`
2. **Existing Phase 10.17 Suite (`tests/phase10_17_completeness_semantics.test.js`, 47/47 Node tests):** Verified locally that `threat_intel_status: "unavailable"` gates to `UNVERIFIED_INCOMPLETE` while `"checked_no_match"` allows `SAFE SIGNALS DETECTED` when static analysis is complete.

---

## 5. Conclusions & Smallest Safe Recommendations
| Finding | Classification | Recommended Smallest Safe Fix |
|---|---|---|
| `sections.behaviour` emits `HIGH` severity `EXECUTABLE_DOWNLOAD_LINK` while `risk_score = 0` and `verdict = SAFE SIGNALS DETECTED` | **Confirmed reporting/consistency bug** (and potential false negative if a real unverified executable link is present) | Align `sections.behaviour` and `indicators`: either require `<a ...href=.*\.(?:exe\|apk\|msi\|bat\|scr)` / actual link context and give uncorroborated executable download links a consistent low/medium indicator (`>= 20` → `LOW RISK`, never `SAFE`), OR downgrade `sections.behaviour` to `severity: "info"` when contextual coercion is absent so a `HIGH` finding never coexists with `0/100` `SAFE SIGNALS DETECTED`. |
| Hosted v18 shows `Static URL and threat-intelligence checks: Not confirmed` alongside `SAFE SIGNALS DETECTED` | **Confirmed reporting bug** (already fixed locally in Phase 10.17, pending deploy) | Deploy Phase 10.17 (`threat_intel_status` + `UNVERIFIED_INCOMPLETE` when `unavailable`). |
| `parseUntrustedHtml` does not inspect `<iframe>` tags, external `<script src>` hosts, or dynamic JS redirects | **Expected behavior** (documented static-HTML scope; `dynamic_content_inspected: false`) | Keep `dynamic_content_inspected: false` disclosed; optionally add lightweight `<iframe>` / external-script count telemetry in `sections.behaviour` (`info` severity) in a future phase. |
| Site not flagged solely for being a movie-download domain | **Expected behavior** | Preserve evidence-based scoring; do not block by category alone. |

**Final Status:** `MIXED_FINDINGS`
