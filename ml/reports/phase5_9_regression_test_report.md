# ScamShield Phase 5.9 — Regression Test Report

**Date:** 2026-11-26

---

## 1. Executed Commands & Exit Codes

- `npm --prefix dashboard run build` (`tsc && vite build`): **Exit code `0`** (`1.58s`).
- `node --test ...` (all 13 Node test files): **Exit code `0`** (`62 / 62` passed, `0` failed).
- `python.exe -m unittest discover -s ml/tests -v`: **Exit code `0`** (`31 / 31` passed, `OK`).
- `docker info --format "{{.ServerVersion}}"`: **Exit code `1`** (`permission denied` on `docker_engine` named pipe in sandbox).
- `node scripts/verify_staging_isolation.js` (preflight without staging env): Expected **Exit code `2`** (`BLOCKED: STAGING_SUPABASE_PROJECT_REF is not set`).
