import logging

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app import __version__
from app.api.v1 import auth, dashboard, findings, ingest, projects, scans, uploads
from app.api.v1 import settings as settings_api
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db import engine
from app.services.queue import redis_healthy

configure_logging()
log = logging.getLogger("cloudguard.api")
settings = get_settings()

app = FastAPI(
    title="CloudGuard Auditor",
    description="DevSecOps security assessment platform for Dockerfiles, Kubernetes, Terraform and GitLab CI.",
    version=__version__,
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CloudGuard-CSRF", "X-Organization-Id"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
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
    return {"message": "CloudGuard Auditor API", "version": __version__}


api.include_router(auth.router)
api.include_router(auth.plans_router)
api.include_router(projects.router)
api.include_router(uploads.router)
api.include_router(scans.router)
api.include_router(findings.router)
api.include_router(dashboard.router)
api.include_router(settings_api.router)
api.include_router(ingest.router)
app.include_router(api)
