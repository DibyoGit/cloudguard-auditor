import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app import __version__
from app.api.deps import api_limiter, client_ip
from app.api.v1 import (
    accounts,
    admin,
    auth,
    compliance,
    dashboard,
    findings,
    ingest,
    organization,
    overview,
    projects,
    remediations,
    reports,
    scans,
    uploads,
)
from app.api.v1 import settings as settings_api
from app.core.config import get_settings
from app.core.logging import configure_logging, request_id_var
from app.db import engine
from app.services.queue import redis_healthy

configure_logging()
log = logging.getLogger("cloudguard.api")
settings = get_settings()



@asynccontextmanager
async def lifespan(_app: FastAPI):
    stop = None
    if settings.scheduler_mode == "inline":
        from app.workers.scheduler import start_inline

        stop = start_inline()
    yield
    if stop is not None:
        stop.set()


app = FastAPI(
    title="CloudGuard",
    description=(
        "Unified cloud security (CSPM), DevSecOps, SOC 2 technical readiness, FinOps and CloudOps assessment platform. "
        "Authenticate with the session cookie (browser) or `Authorization: Bearer <token>` from /api/v1/auth/login; "
        "CI/CLI ingestion uses an organization API key (`Bearer cg_...`)."
    ),
    version=__version__,
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url="/redoc" if settings.environment != "production" else None,
    openapi_url="/openapi.json" if settings.environment != "production" else None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CloudGuard-CSRF", "X-Organization-Id", "X-Request-Id"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")
    rid = rid if rid.isalnum() and len(rid) <= 64 else uuid.uuid4().hex[:16]
    token = request_id_var.set(rid)
    try:
        if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/v1/ingest"):
            try:
                api_limiter.check(f"ip:{client_ip(request)}", settings.api_rate_limit_per_minute)
            except HTTPException as exc:
                return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        response = await call_next(request)
    finally:
        request_id_var.reset(token)
    response.headers["X-Request-Id"] = rid
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if settings.cookie_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):  # never leak stack traces to clients
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/health", tags=["health"])
def health():
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_ok = False
    redis_ok = redis_healthy()
    healthy = db_ok and redis_ok is not False
    return JSONResponse(
        status_code=200 if healthy else 503,
        content={
            "status": "healthy" if healthy else "degraded",
            "application": settings.app_name,
            "version": __version__,
            "database": db_ok,
            "queue": settings.queue_mode,
            "redis": redis_ok,
        },
    )


api = APIRouter(prefix="/api/v1")


@api.get("", tags=["health"])
def api_info():
    return {"message": "CloudGuard API", "version": __version__}


api.include_router(auth.router)
api.include_router(auth.plans_router)
api.include_router(projects.router)
api.include_router(uploads.router)
api.include_router(scans.router)
api.include_router(findings.router)
api.include_router(dashboard.router)
api.include_router(settings_api.router)
api.include_router(ingest.router)
api.include_router(accounts.router)
api.include_router(overview.router)
api.include_router(remediations.router)
api.include_router(compliance.router)
api.include_router(reports.router)
api.include_router(organization.router)
api.include_router(admin.router)
app.include_router(api)
