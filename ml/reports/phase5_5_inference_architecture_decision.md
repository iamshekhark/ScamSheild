# ScamShield Phase 5.5 — Inference Architecture Decision

**Date:** 2026-11-26  
**Selected Option:** **Option A — Secure FastAPI Python Shadow Inference Service (`ml/shadow_service/`)**

---

## 1. Evidence-Based Comparison

| Criterion | Option A: FastAPI Python Service | Option B: ONNX / Portable Export | Option C: Edge-Only / Existing Infra |
|---|---|---|---|
| **Compatibility** | **High** (`fastapi`, `uvicorn`, `pydantic`, `sklearn`, `joblib`, `scipy` already installed) | **Low** (`skl2onnx`, `onnx`, `onnxruntime` not installed; custom `TfidfVectorizer` + `IsotonicRegression` + Python regex featurizers require complex custom ops) | **None** (Deno Edge Runtime cannot unpickle `.joblib` or run `scikit-learn`) |
| **Model & Preprocessing Parity** | **100% Exact** (executes the exact `.joblib` bundles, `scrub_pii`, `normalize_text`, and `Calibrator`) | **Risky** (requires rewriting regex/URL/DOM preprocessing in TypeScript; float/tokenizer drift risk) | N/A |
| **Security** | **High** (stateless, bearer-token auth + rotation, Pydantic strict schemas, no URL fetching, SHA-256 artifact verification, rate limit, size cap) | **High** (if sandboxed Wasm) | N/A |
| **Latency** | **Low** (`~1–5 ms` local/private-network HTTP + `<1 ms` model inference; bounded timeout in Edge Function) | **Low** | N/A |
| **Operational Complexity** | **Low-Medium** (single stateless ASGI service in `ml/shadow_service/app.py`) | **High** (export + TS preprocessor parity maintenance) | N/A |
| **Failure Handling** | **Clean** (non-blocking bounded timeout; Edge Function falls back to `unavailable` with zero user impact) | Clean | N/A |

---

## 2. Decision

Select **Option A (FastAPI Python Shadow Inference Service)** inside `ml/shadow_service/app.py`, authenticating via rotated `SHADOW_BRIDGE_TOKEN` / `SHADOW_BRIDGE_TOKENS` environment variables, verifying artifact SHA-256 hashes against `ml/artifacts/registry.json`, accepting **only** pre-extracted privacy-minimized features (never fetching URLs), and returning strict validated predictions to `inspect-website/index.ts`.
