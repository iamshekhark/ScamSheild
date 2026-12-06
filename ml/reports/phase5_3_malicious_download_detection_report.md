# ScamShield Phase 5.3 — Malicious Download Detection Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`

---

## 1. Root Cause of `Malicious APK Download` (`30/100`) Miss

`parseUntrustedHtml` set `parsed.hasDownloadLink = true` and rendered `EXECUTABLE_DOWNLOAD_LINK` in Section `behaviour`, but **never pushed an indicator into `calculateDeterministicScore`**, leaving `http://quick-support-update.click/download` at `30/100` (`RISKY_TLD` only).

---

## 2. Contextual Rule Added (`SUSPICIOUS_EXECUTABLE_DOWNLOAD`)

`inspect-website/index.ts` now emits `SUSPICIOUS_EXECUTABLE_DOWNLOAD` (`severity: "high"`, `confidence: 0.88`) when `parsed.hasDownloadLink` is `true` **AND** at least one risk signal is present:
- Social-engineering urgency/coercion (`device infected`, `critical security update`, `trojan`, `virus`, `enable unknown sources`, `install ... apk immediately`, `fake bank`, `kyc update`), OR
- Remote-access tool reference (`anydesk`, `teamviewer`, `quicksupport`, etc.), OR
- Non-HTTPS origin (`!isHttps`) or suspicious URL indicator (`urlIntel.indicators.length > 0`).

Legitimate HTTPS Android distribution sites (e.g., `https://f-droid.org/...`) without coercion or untrusted origin remain **`0/100` (`SAFE SIGNALS DETECTED`)**.

---

## 3. Verified Before / After

| Case | Before | After | Triggered Rules (After) |
|---|---|---|---|
| **Legitimate APK distribution (`f-droid.org`)** | `0/100` | **`0/100` (`SAFE SIGNALS DETECTED`)** | None |
| **Malicious APK download (`quick-support-update.click`)** | `30/100` | **`100/100` (`CRITICAL RISK`)** | `RISKY_TLD, TECH_SUPPORT_EXTORTION, REMOTE_ACCESS_SUPPORT_SCAM, SUSPICIOUS_EXECUTABLE_DOWNLOAD` |
| **Fake banking APK (`sbi-rewards-app-update.top`)** | `30–70` | **`100/100` (`CRITICAL RISK`)** | `RISKY_TLD, BRAND_TYPOSQUAT, KYC_ACCOUNT_SUSPENSION_PHISH, SUSPICIOUS_EXECUTABLE_DOWNLOAD` |
