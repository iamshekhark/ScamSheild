# ScamShield — Phase 4 AI Detection & Risk Scoring Audit Report

**Date:** November 23, 2026  
**Status:** AUDIT COMPLETED — Ready for Implementation  
**Governing Runtime:** GRAVITAS Engineering Reliability Kernel (`/gravitas`)  

---

## 1. Executive Summary of Audit Findings

A comprehensive audit of the ScamShield detection modules (`supabase/functions/analyze-scam`, `supabase/functions/scan-email`, `mail-service/src/server.js`, `extension/rules.js`, and `extension/api.js`) revealed substantial architectural discrepancies, false-positive triggers, blind spots for real-world scams, and inconsistent scoring contracts across components.

---

## 2. Root-Cause Analysis: Why Real Scams Are Missed & Legitimate Messages Flagged

### A. Why Real Scams Are Missed (False Negatives)
1. **Narrow Brand Impersonation Rules:** Brand lookalike checks only look for a handful of hardcoded strings (e.g. `paytrn`, `amaz0n`, `paypa1`). Modern phishing attacks use subdomains (e.g., `login.paypal.com.attacker.xyz`), hyphenated lookalikes (`paypal-verification-center.com`), and typosquatting edit distances that evade exact substring matching.
2. **Body Preview Truncation in Mail Services:** Microsoft Graph sync fetches only `bodyPreview` (~255 characters). Phishing emails with pleasant greetings in the first sentence followed by malicious links or urgency in the main body or footer have their malicious content completely omitted from analysis.
3. **`scan-email` Edge Function Completely Omits AI:** Despite declaring `AI_API_KEY`, `supabase/functions/scan-email/index.ts` never invokes the Gemini model. It runs only simple regex rules, missing nuanced social engineering, context mismatches, and advanced phishing techniques.
4. **URL Shorteners & Obfuscated Destinations Unresolved:** Services like `bit.ly`, `tinyurl.com`, `t.co`, and open redirects are treated as ordinary URLs without inspecting their actual destination, allowing malicious redirects to slip through.
5. **Dangerous Scoring Downgrade via Blending:** In `supabase/functions/analyze-scam/index.ts`, when `ruleScore < 75`, the final score is computed as `Math.round(ruleScore * 0.55 + aiResult.aiScore * 0.45)`. If deterministic rules detect a strong threat (e.g. score 65) but AI hallucinates low risk (e.g. 10), the final score drops to 40 (barely suspicious).

### B. Why Legitimate Messages Are Flagged (False Positives)
1. **Isolated Keyword Triggering:** Rules assign additive risk (+20 to +25) solely for words such as `"urgent"`, `"immediately"`, `"verify"`, or `"password"` regardless of legitimate business context (e.g., an authentic password reset notification from a verified sender or a college announcement).
2. **Lack of Sender Domain Authentication:** Legitimate transactional emails from verified official brands (e.g., `no-reply@amazon.com` or `alerts@hdfcbank.com`) receive urgency penalties without checking whether the sender domain matches the official brand whitelist.
3. **TLD Generalization:** All domains using TLDs such as `.site` or `.online` receive flat penalty points (+20), even when used by legitimate registered businesses.

### C. Conflicting Scoring Contracts Across Components
The project currently maintains 4 divergent scoring systems:

| Component | Safe / Low | Caution / Medium | Suspicious / High | Critical |
| :--- | :--- | :--- | :--- | :--- |
| **`analyze-scam`** | 0–24 | 25–49 | 50–74 | 75–100 |
| **`extension/rules.js`** | 0–20 (SAFE), 21–40 (LOW) | 41–60 (MEDIUM) | 61–80 (HIGH) | 81–100 (CRITICAL) |
| **`mail-service`** | 0 (safe), 1–24 (low) | 25–49 (medium) | 50–74 (high) | 75–100 (critical) |
| **User Specification** | **0–19 (Safe/Low)** | **20–39 (Caution)** | **40–69 (Suspicious)** | **70–89 (High)**, **90–100 (Critical)** |

### D. AI Fragility & Prompt Injection Vulnerabilities
1. **Unstructured Output & Markdown Markdown Wrapping:** `analyze-scam` requests JSON via prompt engineering without configuring Gemini's native `response_mime_type: "application/json"`. Responses wrapped in markdown code blocks (` ```json ... ``` `) or containing introductory conversational text often fail `JSON.parse()`.
2. **Silent Failure Mode:** When AI parsing fails, the function catches the exception and returns `null`, silently downgrading the scan to rule-only without indicating AI failure or degraded confidence to the user.
3. **Delimiter Injection:** Content is simply injected between triple quotes (`"""`). An attacker providing malicious instructions with triple quotes can break prompt containment.

---

## 3. Approved Phase 4 Architecture & Design Plan

1. **Unified Hybrid Detection Engine:**
   - Shared deterministic rules module with explainable categories, severities, and confidence.
   - Brand lookalike engine with Levenshtein edit distance, homoglyph normalization, and subdomain extraction.
   - SSRF-safe URL expansion and validation.
2. **Gemini AI Integration:**
   - Strict JSON schema response mode via Gemini API `generationConfig: { response_mime_type: "application/json" }`.
   - Structural prompt injection defense with distinct system instructions and safe input boundaries.
   - Comprehensive output schema: `risk_score`, `confidence`, `classification`, `summary`, `threat_types`, `indicators`, `suspicious_urls`, `sender_analysis`, `recommended_actions`, `evidence`, `limitations`.
3. **Strict Unified Risk Scoring Contract:**
   - Universal 0–100 score mapping: Safe (0–19), Caution (20–39), Suspicious (40–69), High Risk (70–89), Critical Risk (90–100).
   - Invariant: AI can never downgrade confirmed malicious deterministic evidence.
   - Confidence tracked independently from risk score.
   - Inconclusive state when evidence is insufficient or external services fail.
4. **Unified Across All ScamShield Clients:**
   - Synchronize scoring and rules between `supabase/functions/analyze-scam`, `supabase/functions/scan-email`, `mail-service`, and `extension/rules.js`.
5. **Comprehensive Labelled Benchmark Corpus & Evaluation:**
   - Expanded synthetic dataset covering 14 malicious categories and 10 legitimate categories.
   - Formal metrics: Precision, Recall, Accuracy, F1, FPR, FNR, and Confusion Matrix.
