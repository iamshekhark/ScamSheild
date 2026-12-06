"""
ScamShield Phase 5.5 — Secure FastAPI Shadow Inference Service
Stateless, bearer-authenticated, SHA-256 verified, rate-limited, no URL fetching.
"""

import hashlib
import hmac
import json
import os
import sys
import time
from collections import deque
from threading import Lock
from typing import Any, Deque, Dict, Optional

import joblib
import numpy as np
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR  # noqa: E402
from quality_analyzer import normalize_url  # noqa: E402
from shadow_service.contract import (  # noqa: E402
    ALLOWED_URL_MODELS,
    ALLOWED_WEBSITE_MODELS,
    FEATURE_CONTRACT_VERSION,
    ShadowInferenceResponse,
    ShadowModelPrediction,
    ShadowUrlRequest,
    ShadowWebsiteRequest,
)
from website_model.shadow_pipeline import privacy_safe_url, redact_sensitive_text  # noqa: E402

MAX_REQUEST_BYTES = 64 * 1024
RATE_LIMIT_PER_MIN = int(os.environ.get("SHADOW_RATE_LIMIT_PER_MIN", "120"))


class SlidingWindowRateLimiter:
    def __init__(self, max_per_minute: int):
        self.max_per_minute = max(1, max_per_minute)
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= self.max_per_minute:
                return False
            q.append(now)
            return True


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelStore:
    """Loads allowlisted shadow models with SHA-256 verification against registry.json."""

    def __init__(self, artifacts_dir: str = ARTIFACTS_DIR):
        self.artifacts_dir = artifacts_dir
        self.models: Dict[str, Dict[str, Any]] = {}
        self.errors: Dict[str, str] = {}
        self.reload()

    def reload(self):
        self.models.clear()
        self.errors.clear()
        reg_path = os.path.join(self.artifacts_dir, "registry.json")
        if not os.path.exists(reg_path):
            self.errors["registry"] = "registry.json not found"
            return
        with open(reg_path, encoding="utf-8") as f:
            reg = json.load(f)

        targets = [
            ("url", v) for v in ALLOWED_URL_MODELS
        ] + [
            ("website_content", v) for v in ALLOWED_WEBSITE_MODELS
        ]
        for task, version in targets:
            meta = reg.get("tasks", {}).get(task, {}).get("versions", {}).get(version)
            if not meta:
                self.errors[version] = "Not registered in registry.json"
                continue
            if meta.get("production_active"):
                self.errors[version] = "Refused: production_active must be false for shadow bridge"
                continue
            art_path = os.path.join(ML_ROOT, meta.get("artifact_path", ""))
            if not os.path.exists(art_path):
                self.errors[version] = "Artifact file missing"
                continue
            expected_sha = meta.get("artifact_sha256")
            actual_sha = _sha256_file(art_path)
            if expected_sha and actual_sha != expected_sha:
                self.errors[version] = "Artifact SHA-256 integrity mismatch"
                continue
            try:
                bundle = joblib.load(art_path)
                self.models[version] = {"bundle": bundle, "sha256": actual_sha, "task": task}
            except Exception as exc:
                self.errors[version] = f"Load failure: {redact_sensitive_text(str(exc))}"


def _configured_tokens() -> list[str]:
    tokens = []
    multi = os.environ.get("SHADOW_BRIDGE_TOKENS", "")
    for t in multi.split(","):
        if t.strip():
            tokens.append(t.strip())
    single = os.environ.get("SHADOW_BRIDGE_TOKEN", "").strip()
    if single:
        tokens.append(single)
    return tokens


def create_app(artifacts_dir: str = ARTIFACTS_DIR) -> FastAPI:
    app = FastAPI(title="ScamShield Shadow Inference Bridge", version="1.0.0", docs_url=None, redoc_url=None)
    store = ModelStore(artifacts_dir=artifacts_dir)
    limiter = SlidingWindowRateLimiter(RATE_LIMIT_PER_MIN)
    app.state.store = store

    @app.middleware("http")
    async def enforce_request_size_limit(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "Request payload too large"}, status_code=413)
        body = await request.body()
        if len(body) > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "Request payload exceeds 64KB limit"}, status_code=413)
        return await call_next(request)

    def verify_bearer(request: Request, authorization: Optional[str] = Header(default=None)):
        tokens = _configured_tokens()
        if not tokens:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Shadow bridge auth not configured")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
        supplied = authorization[len("Bearer "):].strip()
        if not any(hmac.compare_digest(supplied, tok) for tok in tokens):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer token")
        client_key = request.client.host if request.client else "unknown"
        if not limiter.allow(client_key):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")

    def _score_to_verdict(score: int) -> str:
        if score >= 85:
            return "CRITICAL RISK"
        if score >= 65:
            return "HIGH RISK"
        if score >= 40:
            return "SUSPICIOUS"
        if score >= 20:
            return "LOW RISK"
        return "SAFE SIGNALS DETECTED"

    def _run_url(version: str, raw_url: str) -> ShadowModelPrediction:
        entry = store.models.get(version)
        if not entry:
            return ShadowModelPrediction(model_version=version, status="unavailable", error=store.errors.get(version, "Unavailable"))
        t0 = time.perf_counter()
        try:
            bundle = entry["bundle"]
            classes = bundle["classes"]
            norm = normalize_url(privacy_safe_url(raw_url))
            X = bundle["featurizer"]([{"url": norm}])
            logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
            probs = bundle["calibrator"].transform_probs(logits, raw)[0]
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            leg_idx = classes.index("legitimate")
            threat_prob = float(1.0 - probs[leg_idx])
            raw_threat_prob = float(1.0 - raw[0, leg_idx])
            best_idx = int(np.argmax(probs))
            pred_label = str(classes[best_idx])
            cand_score = int(round(threat_prob * 100))
            return ShadowModelPrediction(
                model_version=version,
                model_name=bundle.get("model_type"),
                artifact_sha256=entry["sha256"],
                status="executed",
                predicted_label=pred_label,
                raw_probability=round(max(0.0, min(1.0, raw_threat_prob)), 4),
                calibrated_probability=round(max(0.0, min(1.0, threat_prob)), 4),
                confidence=round(float(probs[best_idx]), 4),
                candidate_risk_score=cand_score,
                candidate_verdict=_score_to_verdict(cand_score),
                latency_ms=lat_ms,
            )
        except Exception as exc:
            return ShadowModelPrediction(
                model_version=version,
                status="error",
                error=redact_sensitive_text(str(exc)),
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    def _run_website(version: str, req: ShadowWebsiteRequest) -> ShadowModelPrediction:
        entry = store.models.get(version)
        if not entry:
            return ShadowModelPrediction(model_version=version, status="unavailable", error=store.errors.get(version, "Unavailable"))
        t0 = time.perf_counter()
        try:
            bundle = entry["bundle"]
            classes = bundle["classes"]
            sample = {
                "url": privacy_safe_url(req.url),
                "title": redact_sensitive_text(req.title),
                "body_text": redact_sensitive_text(req.body_text),
                "has_password_input": req.has_password_input,
                "has_otp_input": req.has_otp_input,
                "has_card_input": req.has_card_input,
                "external_form_action": req.external_form_action,
                "external_link_ratio": req.external_link_ratio,
                "redirect_count": req.redirect_count,
                "has_suspicious_download": req.has_suspicious_download,
                "has_upi_id": req.has_upi_id,
                "has_phone_number": req.has_phone_number,
                "is_https": req.is_https,
            }
            X = bundle["featurizer"]([sample])
            logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
            probs = bundle["calibrator"].transform_probs(logits, raw)[0]
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            leg_idx = classes.index("legitimate")
            threat_prob = float(1.0 - probs[leg_idx])
            raw_threat_prob = float(1.0 - raw[0, leg_idx])
            thr = float(bundle.get("tuned_threat_threshold", 0.5))
            if threat_prob < thr:
                pred_label = "legitimate"
            else:
                nl = [j for j, c in enumerate(classes) if c != "legitimate"]
                pred_label = str(classes[max(nl, key=lambda j: probs[j])])
            cand_score = int(round(threat_prob * 100))
            conf = float(max(1.0 - threat_prob, threat_prob))
            return ShadowModelPrediction(
                model_version=version,
                model_name=bundle.get("model_type"),
                artifact_sha256=entry["sha256"],
                status="executed",
                predicted_label=pred_label,
                raw_probability=round(max(0.0, min(1.0, raw_threat_prob)), 4),
                calibrated_probability=round(max(0.0, min(1.0, threat_prob)), 4),
                confidence=round(max(0.0, min(1.0, conf)), 4),
                candidate_risk_score=cand_score,
                candidate_verdict=_score_to_verdict(cand_score),
                latency_ms=lat_ms,
            )
        except Exception as exc:
            return ShadowModelPrediction(
                model_version=version,
                status="error",
                error=redact_sensitive_text(str(exc)),
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "scamshield-shadow-bridge"}

    @app.get("/ready")
    def ready():
        return {
            "ready": len(store.models) > 0,
            "environment": os.environ.get("SHADOW_ENVIRONMENT", "staging"),
            "feature_contract_version": FEATURE_CONTRACT_VERSION,
            "production_active": False,
            "loaded_models": sorted(store.models.keys()),
            "unavailable_models": store.errors,
        }

    @app.post("/v1/shadow/url", response_model=ShadowInferenceResponse, dependencies=[Depends(verify_bearer)])
    def infer_url(req: ShadowUrlRequest):
        pred = _run_url(req.model_version, req.url)
        b_status = "ok" if pred.status == "executed" else "degraded"
        return ShadowInferenceResponse(
            inspection_id=req.inspection_id,
            bridge_status=b_status,
            predictions={req.model_version: pred},
        )

    @app.post("/v1/shadow/website", response_model=ShadowInferenceResponse, dependencies=[Depends(verify_bearer)])
    def infer_website(req: ShadowWebsiteRequest):
        preds: Dict[str, ShadowModelPrediction] = {}
        if req.include_url_model:
            preds["url-model-v1.0.0"] = _run_url("url-model-v1.0.0", req.url)
        for v in req.model_versions:
            preds[v] = _run_website(v, req)
        executed = sum(1 for p in preds.values() if p.status == "executed")
        b_status = "ok" if executed == len(preds) else "partial" if executed > 0 else "degraded"
        return ShadowInferenceResponse(
            inspection_id=req.inspection_id,
            bridge_status=b_status,
            predictions=preds,
        )

    return app


app = create_app()
