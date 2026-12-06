# ScamShield Phase 6.2 — Structured Error Handling & Status Integrity

**Date:** 2026-11-26

---

## 1. Structured Error Codes Implemented

| Error Code | HTTP Status | Trigger | Payment / Settlement Integrity |
|---|---|---|---|
| `FUNCTION_NOT_FOUND` | `404` / fetch error | Function not deployed or unreachable | `VERIFICATION_UNAVAILABLE` / `UNVERIFIED` |
| `AUTH_REQUIRED` | `401` | Missing or expired JWT | `VERIFICATION_UNAVAILABLE` |
| `INVALID_REQUEST` | `400` / `405` | Malformed JSON, missing fields, bad method | `VERIFICATION_UNAVAILABLE` |
| `RATE_LIMITED` | `429` | >20 req/min per user | `VERIFICATION_UNAVAILABLE` |
| `PROVIDER_NOT_CONFIGURED` | `200` | Provider env vars unset | `UNVERIFIED` |
| `PROVIDER_TIMEOUT` | `200` | Provider fetch aborted (>6s) | `UNAVAILABLE` / `UNVERIFIED` |
| `PROVIDER_UNAVAILABLE` | `200` | Provider HTTP 5xx / unreachable | `UNAVAILABLE` / `UNVERIFIED` |
| `DATABASE_ERROR` | `500` | `payment_provider_events` upsert error | `VERIFICATION_UNAVAILABLE` |
| `INTERNAL_ERROR` | `500` | Unexpected server exception | `VERIFICATION_UNAVAILABLE` |

No stack traces, tokens, or secrets are exposed in any error response.
