# ScamShield Phase 5 — OCR & Payment Verification Integration Report

**Date:** 2026-11-26  
**Scope:** Alignment of Phase 4 OCR (`ocr-scam-model-v1.0.0`) and UPI Verification (`ml/upi_verifier/`) with Phase 5 Website Inspector

---

## 1. Existing Production & Shadow Capabilities Reused

- **Website Inspector (`supabase/functions/inspect-website/index.ts`)**:
  - Extracts UPI IDs (`@okhdfcbank`, `@okaxis`, `@oksbi`, `@okicici`, `@ybl`, `@ibl`, `@axl`, `@paytm`, `@sbi`, `@upi`), payment/card/OTP form fields, and external form actions from live HTML without duplicating `tests/` or `extension/` regexes.
  - Flags extracted UPI IDs as unverified payment indicators in Section D (`Forms, Logins & Payment Requests`) without ever treating UPI syntax validity as proof of recipient trustworthiness.
- **Phase 4 OCR Model (`ml/reports/phase4_ocr_eval.json`)**:
  - `ocr-scam-model-v1.0.0` (`CharTFIDF_LinearSVM`, `production_active: false`):
    - Test accuracy: `0.9412`, Macro F1: `0.9244`, FPR: `0.2` (`1/5`), FNR: `0.0` (`0/12`).
    - Synthetic extraction eval: UPI extraction precision `1.0`, recall `1.0`, amount extraction accuracy `1.0`.
- **Phase 4 UPI Verifier (`ml/reports/phase4_upi_eval.json`)**:
  - `15/18` (`0.8333`) offline verification cases passed.
  - Enforces single-unverified-report protection (`single_unverified_report_protected: true`) and corroborated-report flagging (`corroborated_report_flagged: true`).

---

## 2. Boundary & Safety Guarantees

- No UPI PINs, passwords, CVVs, or OTPs are collected or stored by `inspect-website` or `WebsiteInspector.tsx`.
- Both `ocr-scam-model-v1.0.0` and `website-content-model-v1.0.0` remain in shadow mode (`production_active: false`).
