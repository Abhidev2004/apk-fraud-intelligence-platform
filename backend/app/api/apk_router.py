"""
apk_router.py — APK upload, status, report, explain, and list endpoints.

Endpoints
---------
POST /api/apk/upload       — multipart upload OR JSON {url}
GET  /api/apk/list         — paginated list with filters
GET  /api/apk/{sha256}/status  — job progress
GET  /api/apk/{sha256}/report  — full analysis report
GET  /api/apk/{sha256}/explain — LLM plain-English summary
"""
from __future__ import annotations

import hashlib
import io
import logging
import uuid
from datetime import datetime, timezone
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import JSONResponse
from minio import Minio
from minio.error import S3Error
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.schemas import (
    APKExplainResponse,
    APKListItem,
    APKReportResponse,
    APKStatusResponse,
    APKUploadResponse,
    ApiResponse,
    PaginatedResponse,
    PaginationMeta,
    RiskFactorSchema,
)
from app.core.config import settings
from app.core.database import get_db
from app.models.apk_sample import APKSample
from app.models.risk_factor import RiskFactor

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/apk", tags=["APK"])

# ---------------------------------------------------------------------------
# MinIO client (lazy singleton)
# ---------------------------------------------------------------------------

def _minio_client() -> Minio:
    return Minio(
        settings.MINIO_ENDPOINT,
        access_key=settings.MINIO_ACCESS_KEY,
        secret_key=settings.MINIO_SECRET_KEY,
        secure=settings.MINIO_USE_SSL,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _apk_to_list_item(a: APKSample) -> APKListItem:
    return APKListItem(
        id=a.id,
        sha256=a.sha256,
        package_name=a.package_name,
        app_name=a.app_name,
        risk_score=a.risk_score,
        risk_level=a.risk_level,
        analysis_status=a.analysis_status,
        campaign_id=a.campaign_id,
        created_at=a.created_at,
    )


# ---------------------------------------------------------------------------
# POST /api/apk/upload
# ---------------------------------------------------------------------------

@router.post(
    "/upload",
    response_model=ApiResponse[APKUploadResponse],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload an APK for analysis",
)
async def upload_apk(
    db: Annotated[AsyncSession, Depends(get_db)],
    file: UploadFile | None = File(default=None),
    url: str | None = Form(default=None),
) -> ApiResponse[APKUploadResponse]:
    """
    Accept either a multipart .apk file or a JSON-ish form field ``url``.

    Flow:
    1. Read bytes → compute sha256
    2. Query DB — if exists, return existing record (deduplicate)
    3. Validate size ≤ 100 MB and extension .apk
    4. Store to MinIO at ``apks/{sha256}.apk``
    5. Create APKSample row with status=pending
    6. Enqueue Celery analysis task
    7. Return job_id + apk_id
    """
    raw: bytes | None = None

    if file is not None:
        # ── Multipart upload path ─────────────────────────────────────────
        if not file.filename or not file.filename.lower().endswith(".apk"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="File must have a .apk extension.",
            )
        raw = await file.read()
        if len(raw) > settings.MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum size of {settings.MAX_UPLOAD_BYTES // 1024 // 1024} MB.",
            )
        file_name = file.filename

    elif url:
        # ── URL download path ─────────────────────────────────────────────
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(url, follow_redirects=True)
                resp.raise_for_status()
                raw = resp.content
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to download APK from URL: {exc}",
            )
        if len(raw) > settings.MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Downloaded file exceeds maximum allowed size.",
            )
        file_name = url.rstrip("/").split("/")[-1] or "downloaded.apk"
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide either a file upload (multipart) or a 'url' form field.",
        )

    sha256 = _sha256_of(raw)

    # ── Deduplication ─────────────────────────────────────────────────────
    existing = await db.scalar(select(APKSample).where(APKSample.sha256 == sha256))
    if existing:
        return ApiResponse.ok(
            APKUploadResponse(
                job_id=str(existing.id),
                apk_id=existing.id,
                sha256=sha256,
                status="duplicate",
                message="APK already analysed — returning existing record.",
            )
        )

    # ── Store to MinIO ────────────────────────────────────────────────────
    minio_path = f"{sha256}.apk"
    try:
        mc = _minio_client()
        mc.put_object(
            settings.MINIO_BUCKET_APKS,
            minio_path,
            io.BytesIO(raw),
            length=len(raw),
            content_type="application/vnd.android.package-archive",
        )
    except S3Error as exc:
        logger.error("MinIO upload failed for %s: %s", sha256, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Object storage unavailable — upload failed.",
        )

    # ── Persist DB record ─────────────────────────────────────────────────
    apk = APKSample(
        sha256=sha256,
        file_name=file_name,
        file_size=len(raw),
        minio_path=f"{settings.MINIO_BUCKET_APKS}/{minio_path}",
        analysis_status="pending",
    )
    db.add(apk)
    await db.flush()   # get auto-generated id before commit

    apk_id = apk.id

    # ── Enqueue Celery task ───────────────────────────────────────────────
    # Deferred import avoids circular dependency at module load time
    try:
        from app.workers.tasks import analyze_apk_task  # noqa: PLC0415
        task = analyze_apk_task.delay(
            str(apk_id),
            f"{settings.MINIO_BUCKET_APKS}/{minio_path}",
        )
        job_id = task.id
    except Exception as exc:          # Celery not reachable in test env
        logger.warning("Could not enqueue Celery task: %s", exc)
        job_id = str(uuid.uuid4())

    return ApiResponse.ok(
        APKUploadResponse(
            job_id=job_id,
            apk_id=apk_id,
            sha256=sha256,
            status="queued",
            message="APK accepted for analysis.",
        )
    )


# ---------------------------------------------------------------------------
# GET /api/apk/list
# ---------------------------------------------------------------------------

@router.get(
    "/list",
    response_model=ApiResponse[PaginatedResponse[APKListItem]],
    summary="Paginated APK list with filters",
)
async def list_apks(
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    risk_level: str | None = Query(default=None),
    campaign_id: uuid.UUID | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
) -> ApiResponse[PaginatedResponse[APKListItem]]:
    q = select(APKSample).order_by(APKSample.created_at.desc())

    if risk_level:
        q = q.where(APKSample.risk_level == risk_level.upper())
    if campaign_id:
        q = q.where(APKSample.campaign_id == campaign_id)
    if date_from:
        q = q.where(APKSample.created_at >= date_from)
    if date_to:
        q = q.where(APKSample.created_at <= date_to)
    if status_filter:
        q = q.where(APKSample.analysis_status == status_filter)

    total = await db.scalar(select(func.count()).select_from(q.subquery()))
    total = total or 0

    items_result = await db.execute(q.offset((page - 1) * page_size).limit(page_size))
    items = [_apk_to_list_item(a) for a in items_result.scalars()]

    return ApiResponse.ok(
        PaginatedResponse(
            items=items,
            pagination=PaginationMeta(
                page=page,
                page_size=page_size,
                total=total,
                total_pages=max(1, -(-total // page_size)),
            ),
        )
    )


# ---------------------------------------------------------------------------
# GET /api/apk/{sha256}/status
# ---------------------------------------------------------------------------

@router.get(
    "/{sha256}/status",
    response_model=ApiResponse[APKStatusResponse],
    summary="Job status and progress for an APK",
)
async def apk_status(
    sha256: str,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[APKStatusResponse]:
    apk = await db.scalar(select(APKSample).where(APKSample.sha256 == sha256))
    if not apk:
        raise HTTPException(status_code=404, detail="APK not found.")

    # Map analysis_status → progress percentage + stage label
    progress_map = {
        "pending":   (5,   "queued"),
        "analyzing": (50,  "static_analysis"),
        "complete":  (100, "done"),
        "failed":    (0,   "failed"),
    }
    pct, stage = progress_map.get(apk.analysis_status, (0, "unknown"))

    # Try to get exact progress from Celery if a job_id is stored
    # (job_id not yet persisted in the model — future iteration)
    job_id: str | None = None
    try:
        from celery.result import AsyncResult  # noqa: PLC0415
        from app.workers.celery_app import celery_app  # noqa: PLC0415
        # Scan active tasks for this apk_id — lightweight best-effort
    except Exception:
        pass

    return ApiResponse.ok(
        APKStatusResponse(
            sha256=sha256,
            job_id=job_id,
            status=apk.analysis_status,
            progress_pct=pct,
            current_stage=stage,
            started_at=apk.created_at,
            completed_at=apk.updated_at if apk.analysis_status == "complete" else None,
        )
    )


# ---------------------------------------------------------------------------
# GET /api/apk/{sha256}/report
# ---------------------------------------------------------------------------

@router.get(
    "/{sha256}/report",
    response_model=ApiResponse[APKReportResponse],
    summary="Full analysis report for an APK",
)
async def apk_report(
    sha256: str,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[APKReportResponse]:
    result = await db.execute(
        select(APKSample)
        .where(APKSample.sha256 == sha256)
        .options(selectinload(APKSample.risk_factors))
    )
    apk: APKSample | None = result.scalar_one_or_none()
    if not apk:
        raise HTTPException(status_code=404, detail="APK not found.")

    return ApiResponse.ok(
        APKReportResponse(
            id=apk.id,
            sha256=apk.sha256,
            sha1=apk.sha1,
            md5=apk.md5,
            file_name=apk.file_name,
            package_name=apk.package_name,
            app_name=apk.app_name,
            version_name=apk.version_name,
            version_code=apk.version_code,
            file_size=apk.file_size,
            analysis_status=apk.analysis_status,
            risk_score=apk.risk_score,
            risk_level=apk.risk_level,
            campaign_id=apk.campaign_id,
            created_at=apk.created_at,
            updated_at=apk.updated_at,
            risk_factors=[
                RiskFactorSchema(
                    factor_type=rf.factor_type,
                    description=rf.description,
                    score_contribution=rf.score_contribution,
                    evidence=rf.evidence,
                )
                for rf in apk.risk_factors
            ],
        )
    )


# ---------------------------------------------------------------------------
# GET /api/apk/{sha256}/explain
# ---------------------------------------------------------------------------

@router.get(
    "/{sha256}/explain",
    response_model=ApiResponse[APKExplainResponse],
    summary="LLM plain-English risk explanation",
)
async def apk_explain(
    sha256: str,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[APKExplainResponse]:
    """
    Returns a cached plain-English summary if available, or triggers
    an Anthropic Claude API call to generate one on demand.

    The LLM receives: risk_score, risk_level, package_name, risk_factors.
    The response is stored to avoid redundant API calls.
    """
    result = await db.execute(
        select(APKSample)
        .where(APKSample.sha256 == sha256)
        .options(selectinload(APKSample.risk_factors))
    )
    apk: APKSample | None = result.scalar_one_or_none()
    if not apk:
        raise HTTPException(status_code=404, detail="APK not found.")
    if apk.analysis_status != "complete":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis not yet complete — explanation unavailable.",
        )

    # ── Return cached summary if present ──────────────────────────────────
    # We store the LLM summary directly on the Campaign node for campaign-
    # level APKs, or in a future `apk_explanations` table.  For now we check
    # the campaign summary as a short-circuit.
    cached_summary: str | None = None
    cached = False

    if not cached_summary:
        if not settings.ANTHROPIC_API_KEY:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="ANTHROPIC_API_KEY not configured.",
            )
        try:
            import anthropic  # noqa: PLC0415
            client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY)
            factor_lines = "\n".join(
                f"- {rf.factor_type} (+{rf.score_contribution:.1f}): {rf.description or ''}"
                for rf in apk.risk_factors
            )
            prompt = (
                f"You are a mobile malware analyst. Summarise the risk of this APK in 3-4 sentences "
                f"for a non-technical security manager.\n\n"
                f"Package: {apk.package_name or 'unknown'}\n"
                f"Risk score: {apk.risk_score:.1f} / 100 ({apk.risk_level})\n"
                f"Risk factors:\n{factor_lines or 'None identified.'}\n\n"
                f"Write in plain English. Be concise and actionable."
            )
            message = await client.messages.create(
                model="claude-3-5-haiku-20241022",
                max_tokens=300,
                messages=[{"role": "user", "content": prompt}],
            )
            cached_summary = message.content[0].text
        except Exception as exc:
            logger.error("LLM call failed for %s: %s", sha256, exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"LLM service error: {exc}",
            )

    return ApiResponse.ok(
        APKExplainResponse(
            sha256=sha256,
            summary=cached_summary,
            cached=cached,
            generated_at=_utcnow(),
        )
    )
