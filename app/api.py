from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import Settings, load_settings
from app.logger import get_logger
from app.security import SIEMAuthManager, SlidingRateLimiter
from app.siem_rules import LogCorrelator
from app.storage import SIEMStore


class AuthRequest(BaseModel):
    api_key: str = Field(..., min_length=8, max_length=256)


class LogIngestRequest(BaseModel):
    service: str = Field(default="edge-api", min_length=2, max_length=80)
    source_ip: str = Field(default="198.51.100.24", min_length=3, max_length=64)
    level: Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"] = "WARN"
    message: str = Field(..., min_length=2, max_length=8000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BatchIngestRequest(BaseModel):
    entries: list[LogIngestRequest] = Field(..., min_length=1, max_length=100)


class AlertTriageRequest(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"] = "ACKNOWLEDGED"


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    cfg = custom_settings or load_settings()
    logger = get_logger("cloud-native-log-analyzer", cfg.log_level)
    store = SIEMStore(cfg.data_dir)
    auth = SIEMAuthManager(cfg.siem_api_key, cfg.session_secret)
    limiter = SlidingRateLimiter(cfg.rate_limit_rpm, 60)
    correlator = LogCorrelator(cfg.bruteforce_burst_threshold, 30)

    app = FastAPI(title="Cloud-Native Log Analyzer SIEM", version="1.0.0")
    app.state.store = store
    app.state.settings = cfg

    @app.middleware("http")
    async def security_and_throttle(request: Request, call_next) -> Response:
        if request.url.path.startswith("/api/"):
            ip = request.client.host if request.client else "unknown"
            if not limiter.allow(ip):
                return JSONResponse(status_code=429, content={"error": "Rate limit exceeded"})
        response = await call_next(request)
        response.headers["X-Request-ID"] = secrets.token_hex(6)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'"
        )
        return response

    def require_operator(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> str:
        if x_api_key and auth.verify_api_key(x_api_key.strip()):
            return "siem-shipper"
        if authorization and authorization.lower().startswith("bearer "):
            claims = auth.verify_jwt(authorization[7:].strip())
            if claims:
                return str(claims.get("sub", "soc-siem-lead"))
        raise HTTPException(status_code=401, detail="Operator authentication required (Bearer JWT or X-API-Key)")

    def dispatch_webhook(alert: dict[str, Any]) -> None:
        if not cfg.alert_webhook_url or alert.get("severity") != "CRITICAL":
            return
        try:
            with httpx.Client(timeout=2.0) as client:
                client.post(cfg.alert_webhook_url, json=alert)
        except httpx.HTTPError as exc:
            logger.warning("outbound alert webhook dispatch skipped: %s", exc)

    def health_payload() -> JSONResponse:
        try:
            store.ping()
            return JSONResponse(
                status_code=200,
                content={"status": "ok", "service": "cloud-native-log-analyzer", "version": "v1.0.0", **store.stats()},
            )
        except Exception as exc:
            logger.error("health check error: %s", exc)
            return JSONResponse(status_code=503, content={"status": "degraded"})

    @app.get("/healthz")
    def healthz():
        return health_payload()

    @app.get("/readyz")
    def readyz():
        return health_payload()

    @app.get("/api/health")
    def api_health():
        return health_payload()

    @app.post("/api/auth/session")
    def create_session(req: AuthRequest):
        if not auth.verify_api_key(req.api_key.strip()):
            store.record_event("anonymous", "AUTH_FAILURE", "invalid SIEM API key")
            raise HTTPException(status_code=401, detail="Invalid SIEM API key")
        token = auth.issue_jwt()
        store.record_event("soc-siem-lead", "AUTH_SUCCESS", "issued HS256 JWT session")
        return {"token": token, "actor": "soc-siem-lead", "expires_in": 28800}

    @app.post("/api/ingest", status_code=201)
    def ingest_log(req: LogIngestRequest, actor: str = Depends(require_operator)):
        matched = correlator.evaluate(service=req.service, source_ip=req.source_ip, message=req.message)
        saved_log, saved_alerts = store.save_log_and_alerts(req.model_dump(), matched)
        for al in saved_alerts:
            dispatch_webhook(al)
        if saved_alerts:
            store.record_event(actor, "ALERT_TRIGGERED", f"{saved_alerts[0]['rule_id']} src={req.source_ip}")
        logger.info("ingested log id=%s alerts=%d", saved_log["id"], len(saved_alerts))
        return {"log": saved_log, "alerts": saved_alerts}

    @app.post("/api/ingest/batch", status_code=201)
    def ingest_batch(req: BatchIngestRequest, actor: str = Depends(require_operator)):
        total_alerts = 0
        alerts_out: list[dict[str, Any]] = []
        for entry in req.entries:
            matched = correlator.evaluate(service=entry.service, source_ip=entry.source_ip, message=entry.message)
            _, saved_alerts = store.save_log_and_alerts(entry.model_dump(), matched)
            total_alerts += len(saved_alerts)
            alerts_out.extend(saved_alerts)
        store.record_event(actor, "BATCH_INGEST", f"logs={len(req.entries)} alerts={total_alerts}")
        return {"ingested": len(req.entries), "alerts_count": total_alerts, "alerts": alerts_out}

    @app.get("/api/dashboard/alerts")
    def list_alerts(actor: str = Depends(require_operator)):
        return {"alerts": store.list_alerts(40), **store.stats()}

    @app.patch("/api/dashboard/alerts/{alert_id}")
    def update_alert_status(alert_id: str, req: AlertTriageRequest, actor: str = Depends(require_operator)):
        updated = store.acknowledge_alert(alert_id, req.status)
        if not updated:
            raise HTTPException(status_code=404, detail="SIEM alert not found")
        store.record_event(actor, "ALERT_TRIAGE", f"{alert_id} -> {req.status}")
        return updated

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/")
        def serve_index():
            return FileResponse(str(static_dir / "index.html"))

    return app
