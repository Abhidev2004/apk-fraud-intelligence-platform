"""
main.py — FastAPI application entry-point.

Structured logging is configured at module-import time so that every logger
created by any subsequent import also picks up the JSON / console format.

Startup sequence
----------------
1. PostgreSQL — create tables (dev only) + verify connection
2. Neo4j     — verify connectivity + apply schema constraints
3. MobSF     — HTTP ping to /api/v1/ping
4. MinIO     — ensure required buckets exist

Middleware stack (outermost → innermost)
-----------------------------------------
CORSMiddleware → RequestLoggingMiddleware → Routes

Health endpoints
----------------
GET /health          — aggregated liveness check (all services)
GET /health/graph    — Neo4j-only liveness (existing)
"""
from __future__ import annotations

import contextlib
import logging
import threading
import time

# Configure structured logging before any other app imports use logging
from app.core.logging_config import configure_logging  # noqa: E402
configure_logging()
from collections.abc import AsyncGenerator

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from minio import Minio
from minio.error import S3Error
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.alerts_router import router as alerts_router
from app.api.apk_router import router as apk_router
from app.api.campaigns_router import router as campaigns_router
from app.api.golden_master_router import router as golden_master_router
from app.api.graph_router import router as graph_router
from app.api.schemas import ApiResponse, HealthResponse, ServiceStatus
from app.core.config import settings
from app.core.database import close_db, init_db
from app.core.neo4j_driver import (
    close_neo4j,
    get_driver,
    get_session as neo4j_session,
    init_neo4j,
)
from app.services import graph_service

logger = logging.getLogger(__name__)


# ===========================================================================
# Request-logging middleware
# ===========================================================================

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Logs every request with method, path, status code, and latency.

    Excluded paths: /health* (avoid log spam from k8s probes)
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path.startswith("/health"):
            return await call_next(request)

        start = time.perf_counter()
        response: Response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000

        logger.info(
            "%s %s → %d  (%.1f ms)",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        # Propagate latency as a response header for client-side tracing
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.1f}"
        return response


# ===========================================================================
# Service-health helpers
# ===========================================================================

async def _check_postgres() -> ServiceStatus:
    """Ping PostgreSQL via a lightweight SQLAlchemy execute."""
    from sqlalchemy import text  # noqa: PLC0415
    from app.core.database import engine  # noqa: PLC0415

    t0 = time.perf_counter()
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return ServiceStatus(ok=True, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
    except Exception as exc:
        return ServiceStatus(ok=False, detail=str(exc))


async def _check_neo4j() -> ServiceStatus:
    """Ping Neo4j via driver.verify_connectivity()."""
    t0 = time.perf_counter()
    try:
        driver = get_driver()
        await driver.verify_connectivity()
        return ServiceStatus(ok=True, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
    except Exception as exc:
        return ServiceStatus(ok=False, detail=str(exc))


async def _check_mobsf() -> ServiceStatus:
    """GET MobSF /api/v1/ping — expects 200."""
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(
                f"{settings.MOBSF_URL}/api/v1/ping",
                headers={"Authorization": settings.MOBSF_API_KEY},
            )
        ok = resp.status_code == 200
        return ServiceStatus(
            ok=ok,
            latency_ms=round((time.perf_counter() - t0) * 1000, 1),
            detail=None if ok else f"HTTP {resp.status_code}",
        )
    except Exception as exc:
        return ServiceStatus(ok=False, detail=str(exc))


async def _check_minio() -> ServiceStatus:
    """List buckets to verify MinIO is reachable."""
    t0 = time.perf_counter()
    try:
        mc = Minio(
            settings.MINIO_ENDPOINT,
            access_key=settings.MINIO_ACCESS_KEY,
            secret_key=settings.MINIO_SECRET_KEY,
            secure=settings.MINIO_USE_SSL,
        )
        mc.list_buckets()
        return ServiceStatus(ok=True, latency_ms=round((time.perf_counter() - t0) * 1000, 1))
    except Exception as exc:
        return ServiceStatus(ok=False, detail=str(exc))


async def _ensure_minio_buckets() -> None:
    """Create required MinIO buckets if they don't already exist."""
    mc = Minio(
        settings.MINIO_ENDPOINT,
        access_key=settings.MINIO_ACCESS_KEY,
        secret_key=settings.MINIO_SECRET_KEY,
        secure=settings.MINIO_USE_SSL,
    )
    for bucket in (
        settings.MINIO_BUCKET_APKS,
        settings.MINIO_BUCKET_REPORTS,
        settings.MINIO_BUCKET_MODELS,
    ):
        try:
            if not mc.bucket_exists(bucket):
                mc.make_bucket(bucket)
                logger.info("Created MinIO bucket: %s", bucket)
            else:
                logger.debug("MinIO bucket already exists: %s", bucket)
        except S3Error as exc:
            logger.error("Failed to create MinIO bucket %s: %s", bucket, exc)


# ===========================================================================
# Lifespan
# ===========================================================================

@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Ordered startup → yield → shutdown."""

    # ── 1. PostgreSQL ────────────────────────────────────────────────────────
    logger.info("[startup] Initialising PostgreSQL …")
    if settings.APP_ENV in ("development", "test"):
        await init_db()
    pg_status = await _check_postgres()
    if not pg_status.ok:
        logger.critical("[startup] PostgreSQL unreachable: %s", pg_status.detail)
    else:
        logger.info("[startup] PostgreSQL OK (%.1f ms)", pg_status.latency_ms)

    # ── 2. Neo4j ─────────────────────────────────────────────────────────────
    logger.info("[startup] Connecting to Neo4j …")
    try:
        await init_neo4j()
        async with neo4j_session() as session:
            await graph_service.apply_schema(session)
        logger.info("[startup] Neo4j OK — schema applied.")
    except Exception as exc:
        logger.error("[startup] Neo4j init failed: %s", exc)

    # ── 3. MobSF reachability ────────────────────────────────────────────────
    logger.info("[startup] Checking MobSF …")
    mobsf_status = await _check_mobsf()
    if not mobsf_status.ok:
        logger.warning("[startup] MobSF not reachable: %s", mobsf_status.detail)
    else:
        logger.info("[startup] MobSF OK (%.1f ms)", mobsf_status.latency_ms)

    # ── 4. MinIO buckets ─────────────────────────────────────────────────────
    logger.info("[startup] Ensuring MinIO buckets …")
    try:
        await _ensure_minio_buckets()   # run_in_executor not needed — minio-py is fast
        logger.info("[startup] MinIO buckets OK.")
    except Exception as exc:
        logger.error("[startup] MinIO bucket setup failed: %s", exc)

    # ── 5. CertStream monitor (background thread) ───────────────────────
    logger.info("[startup] Launching CertStream monitor thread …")
    _certstream_thread: threading.Thread | None = None
    try:
        from app.services.intel.certstream_monitor import get_certstream_monitor  # noqa: PLC0415
        _cs_monitor = get_certstream_monitor()
        _certstream_thread = _cs_monitor.start_monitoring()
        logger.info("[startup] CertStream monitor thread running.")
    except Exception as exc:
        logger.warning(
            "[startup] CertStream monitor failed to start (non-fatal): %s", exc
        )

    yield  # ── application running ─────────────────────────────────────

    # ── Shutdown ────────────────────────────────────────────────────────
    if _certstream_thread is not None:
        logger.info("[shutdown] Stopping CertStream monitor …")
        try:
            from app.services.intel.certstream_monitor import get_certstream_monitor  # noqa: PLC0415
            get_certstream_monitor().stop()
        except Exception:
            pass
        _certstream_thread.join(timeout=3)
        logger.info("[shutdown] CertStream monitor stopped.")
    logger.info("[shutdown] Closing PostgreSQL pool …")
    await close_db()
    logger.info("[shutdown] Closing Neo4j driver …")
    await close_neo4j()


# ===========================================================================
# Application factory
# ===========================================================================

def create_app() -> FastAPI:
    app = FastAPI(
        title="APK Fraud Intelligence Platform",
        version=settings.VERSION,
        description=(
            "Security analytics platform for detecting and attributing "
            "fraudulent Android APKs via static analysis, graph correlation, "
            "and ML-based campaign clustering."
        ),
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    # ── Middleware (order matters — outermost first) ──────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(RequestLoggingMiddleware)

    # ── Routers ───────────────────────────────────────────────────────────────
    app.include_router(apk_router)
    app.include_router(campaigns_router)
    app.include_router(graph_router)
    app.include_router(alerts_router)
    app.include_router(golden_master_router)

    # ── Health endpoints ──────────────────────────────────────────────────────

    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["health"],
        summary="Aggregated liveness check across all services",
    )
    async def health_check() -> HealthResponse:
        """
        Returns the liveness status of every downstream dependency.

        Overall ``status`` is:
        - ``healthy``  — all services OK
        - ``degraded`` — some services OK (e.g. MobSF down but DB fine)
        - ``unhealthy`` — critical services (DB / Neo4j) down
        """
        pg, neo4j, mobsf, minio = (
            await _check_postgres(),
            await _check_neo4j(),
            await _check_mobsf(),
            await _check_minio(),
        )

        critical_ok = pg.ok and neo4j.ok
        all_ok = critical_ok and mobsf.ok and minio.ok

        if all_ok:
            overall = "healthy"
        elif critical_ok:
            overall = "degraded"
        else:
            overall = "unhealthy"

        return HealthResponse(
            status=overall,
            version=settings.VERSION,
            services={
                "postgres": pg,
                "neo4j":    neo4j,
                "mobsf":    mobsf,
                "minio":    minio,
            },
        )

    @app.get(
        "/health/graph",
        tags=["health"],
        summary="Neo4j-only liveness check",
    )
    async def graph_health() -> dict:
        driver = get_driver()
        await driver.verify_connectivity()
        return {"neo4j": "ok"}

    return app


# Module-level singleton — referenced by uvicorn
app = create_app()
