"""
Local FastAPI Website Intelligence Service (Phase 11).
Provides POST /v1/inspect and GET /health for the local ScamShield Dashboard
and automated test suite without modifying production Supabase Edge Functions.
"""

from collections import deque
from threading import Lock
import time
from typing import Deque, Dict

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from .evidence_engine import inspect_website_static
from .fetcher import SafeWebsiteFetcher
from .models import WebsiteIntelligenceReport


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    include_dynamic: bool = False
    include_linked_pages: bool = False


class _RateLimiter:
    def __init__(self, max_per_min: int = 60) -> None:
        self.max_per_min = max_per_min
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= self.max_per_min:
                return False
            q.append(now)
            return True


def create_app(fetcher: SafeWebsiteFetcher | None = None) -> FastAPI:
    app = FastAPI(
        title="ScamShield Website Intelligence Service",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )
    limiter = _RateLimiter(max_per_min=60)
    active_fetcher = fetcher or SafeWebsiteFetcher()

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "scamshield-website-intelligence", "schema_version": "1.0"}

    @app.post("/v1/inspect", response_model=WebsiteIntelligenceReport)
    def inspect_endpoint(req: InspectRequest, request: Request):
        client_host = request.client.host if request.client else "local"
        if not limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly.",
            )
        return inspect_website_static(
            req.url,
            fetcher=active_fetcher,
            include_dynamic=req.include_dynamic,
        )

    return app


app = create_app()
