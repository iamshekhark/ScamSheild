# ScamShield Phase 5.5 — Operational Validation Report

**Date:** 2026-11-26  
**Scope:** Controlled operational validation against live local FastAPI bridge (`uvicorn`) and `TestClient`

---

## 1. Operational Scenarios Validated

- **Legitimate, Malicious & Ambiguous Fixtures:** `10` controlled website fixtures executed end-to-end across all `3` shadow models (`30/30` predictions matched offline pipeline).
- **Missing / Corrupted Model Artifact:** Verified `bridge_status: "partial"` with `"status": "unavailable"` for the affected model and `"executed"` for healthy models.
- **Invalid Schema & Oversized Payload:** Verified `422` on extra fields, `file://` URLs, and unallowlisted model versions; `413` on `> 64 KB` body.
- **Auth Failure & Secret Rotation:** Verified `401` on missing/wrong bearer token and `200` with rotated token in `SHADOW_BRIDGE_TOKENS`.
- **Non-Deployed / Offline Boundary:** Live Supabase Edge Function -> external bridge network calls in production cloud were **not** performed (no deployment).
