# ScamShield Phase 5.6 — Operational Metrics Report

**Date:** 2026-11-26  
**Scope:** Local `uvicorn` staging bridge (`127.0.0.1:18956`, `n = 20` authorized `/v1/shadow/website` requests)

---

## 1. Measured Latency & Execution Metrics (Local Staging)

- **Bridge Availability (Local Test Run):** `20 / 20` authorized requests succeeded (`100%` during test run; sample size `n=20` is too small to claim production SLA uptime).
- **Inference Failure / Timeout Rate (Authorized Requests):** `0 / 20` (`0%`).
- **End-to-End Local HTTP Bridge Round-Trip Latency (`n = 20`):**
  - **p50:** `61.87 ms`
  - **p95:** `64.83 ms`
  - **p99:** `64.83 ms`
- **Per-Model In-Process Inference Latency (`website-content-model-v1.2.0`):** `1.795 ms – 2.721 ms`.
- **Per-Model Execution Coverage:** `url-model-v1.0.0`: `8/8`, `website-content-model-v1.1.0`: `7/7`, `website-content-model-v1.2.0`: `7/7`.
- **Remote Cloud Staging Metrics:** Unavailable (`0` remote deployments).
