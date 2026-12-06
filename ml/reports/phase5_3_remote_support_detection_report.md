# ScamShield Phase 5.3 — Remote Support Detection Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`

---

## 1. Root Cause of `Fake Microsoft Support` (`30/100`) Miss

In Phase 5.2, `https://microsoft-certified-helpline.online/support` (`"Windows Defender Alert: Call helpline and install TeamViewer or AnyDesk immediately."`) scored only `30/100` (`RISKY_TLD` only), because `inspect-website` did not correlate remote-access tool references with fake system warnings or tech-support helpline coercion.

---

## 2. Contextual Rule Added (`REMOTE_ACCESS_SUPPORT_SCAM`)

`inspect-website/index.ts` now emits `REMOTE_ACCESS_SUPPORT_SCAM` (`severity: "high"`, `confidence: 0.90`) **only** when BOTH conditions hold:
1. Remote-access software is referenced (`anydesk`, `teamviewer`, `quicksupport`, `rustdesk`, `ultraviewer`, `screenconnect`), **AND**
2. Fake-support / system-warning / screen-sharing coercion context is present (`defender alert`, `system warning/infected`, `zeus trojan`, `virus detected`, `toll-free helpline`, `call helpline`, `certified tech support`, `remote assistance`, `screen share/sharing`).

---

## 3. Verified Before / After

| Case | Before | After | Triggered Rules (After) |
|---|---|---|---|
| **Legitimate remote-support site (`anydesk.com/en/downloads`)** | `0/100` | **`0/100` (`SAFE SIGNALS DETECTED`)** | None |
| **Fake Microsoft support (`microsoft-certified-helpline.online`)** | `30/100` | **`100/100` (`CRITICAL RISK`)** | `RISKY_TLD, TECH_SUPPORT_EXTORTION, REMOTE_ACCESS_SUPPORT_SCAM` |
| **Remote-access scam instructions (`bank-kyc-helpdesk.site`)** | `30–90` | **`100/100` (`CRITICAL RISK`)** | `RISKY_TLD, CREDENTIAL_HARVESTING_OTP, REMOTE_ACCESS_SUPPORT_SCAM` |
