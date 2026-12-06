# Phase 8.8 — Confidence & Verification Report

## Changes Implemented
- **WebsiteInspector (`dashboard/src/components/WebsiteInspector.tsx`)**:
  - Removed `"Unavailable (Fallback)"`, `"Unavailable (No ML executed)"`, and `"UNVERIFIED · UNREVIEWED"`.
  - When `model_probability` is absent (no ML executed), hides model probability/confidence cards and displays `"Analysis performed using deterministic security rules."`.
  - When human ground-truth is unreviewed, hides verification badges and shows `"Verification is not available for this result."`.
- **Extension Popup (`extension/popup.js`)**:
  - Hides `#res-confidence` when `model_confidence` is not numeric (rules-only scan).
  - Changed scan state banner from `"Verified · <LEVEL>"` to `"Scan complete · <LEVEL>"` so rule scans are never presented as human-verified facts.
- **Email Protection (`dashboard/src/components/EmailProtection.tsx`)**:
  - Replaced `"Unavailable"` confidence label on rule-based scans with `"Deterministic rules"`.
