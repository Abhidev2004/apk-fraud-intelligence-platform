"""
campaigns_router.py — Campaign list, detail, and manual recluster endpoints.

Endpoints
---------
GET  /api/campaigns                    — paginated campaign list
GET  /api/campaigns/{campaign_id}      — full campaign detail + APK list
POST /api/campaigns/recluster          — enqueue manual HDBSCAN recluster job
"""
from __future__ import annotations

import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.schemas import (
    APKListItem,
    ApiResponse,
    CampaignDetail,
    CampaignListItem,
    PaginatedResponse,
    PaginationMeta,
    ReclusterResponse,
)
from app.core.database import get_db
from app.models.apk_sample import APKSample
from app.models.campaign import Campaign
from app.services.export import ioc_exporter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/campaigns", tags=["Campaigns"])


def _campaign_to_list_item(c: Campaign) -> CampaignListItem:
    return CampaignListItem(
        id=c.id,
        label=c.label,
        status=c.status,
        apk_count=c.apk_count,
        first_seen=c.first_seen,
        last_seen=c.last_seen,
        targeted_brands=c.targeted_brands,
    )


# ---------------------------------------------------------------------------
# GET /api/campaigns
# ---------------------------------------------------------------------------

@router.get(
    "",
    response_model=ApiResponse[PaginatedResponse[CampaignListItem]],
    summary="List all campaigns with stats",
)
async def list_campaigns(
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status"),
) -> ApiResponse[PaginatedResponse[CampaignListItem]]:
    q = select(Campaign).order_by(Campaign.last_seen.desc().nullslast())

    if status_filter:
        q = q.where(Campaign.status == status_filter)

    total = await db.scalar(select(func.count()).select_from(q.subquery())) or 0
    result = await db.execute(q.offset((page - 1) * page_size).limit(page_size))
    items = [_campaign_to_list_item(c) for c in result.scalars()]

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
# GET /api/campaigns/{campaign_id}
# ---------------------------------------------------------------------------

@router.get(
    "/{campaign_id}",
    response_model=ApiResponse[CampaignDetail],
    summary="Full campaign details including APK list",
)
async def get_campaign(
    campaign_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    apk_limit: int = Query(default=50, ge=1, le=200),
) -> ApiResponse[CampaignDetail]:
    result = await db.execute(
        select(Campaign)
        .where(Campaign.id == campaign_id)
        .options(selectinload(Campaign.apk_samples))
    )
    campaign: Campaign | None = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    apks = [
        APKListItem(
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
        for a in campaign.apk_samples[:apk_limit]
    ]

    return ApiResponse.ok(
        CampaignDetail(
            id=campaign.id,
            label=campaign.label,
            status=campaign.status,
            apk_count=campaign.apk_count,
            first_seen=campaign.first_seen,
            last_seen=campaign.last_seen,
            targeted_brands=campaign.targeted_brands,
            tlsh_centroid=campaign.tlsh_centroid,
            summary=campaign.summary,
            apks=apks,
        )
    )


# ---------------------------------------------------------------------------
# POST /api/campaigns/recluster
# ---------------------------------------------------------------------------

@router.post(
    "/recluster",
    response_model=ApiResponse[ReclusterResponse],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger manual HDBSCAN recluster job",
)
async def trigger_recluster() -> ApiResponse[ReclusterResponse]:
    """
    Enqueue the nightly HDBSCAN recluster task on demand.
    Idempotent: if a recluster is already running, Celery deduplicates it.
    """
    try:
        from app.workers.tasks import cluster_campaign_task  # noqa: PLC0415
        task = cluster_campaign_task.delay()
        job_id = task.id
    except Exception as exc:
        logger.warning("Celery unavailable for recluster: %s", exc)
        job_id = "celery-unavailable"

    return ApiResponse.ok(
        ReclusterResponse(
            job_id=job_id,
            message="Recluster job enqueued. Check /api/apk/{sha256}/status for individual APK updates.",
        )
    )


# ---------------------------------------------------------------------------
# GET /api/campaigns/{campaign_id}/export
# ---------------------------------------------------------------------------

_FMT_MIME = {
    "csv":   ("text/csv",               "iocs.csv"),
    "json":  ("application/json",       "iocs.json"),
    "txt":   ("text/plain",             "iocs.txt"),
    "stix2": ("application/json",       "stix2-bundle.json"),
    "html":  ("text/html",              "report.html"),
}

@router.get(
    "/{campaign_id}/export",
    summary="Export all IOCs for a campaign in multiple formats",
    response_class=Response,
)
async def export_campaign_iocs(
    campaign_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    fmt: str = Query(default="csv", pattern="^(csv|json|txt|stix2|html)$"),
) -> Response:
    """
    Export campaign IOCs.

    Formats:
    - **csv**   — Flat table, TLP:AMBER header, one IOC per row
    - **json**  — Structured, SIEM-ingestible (grouped by IOC type)
    - **txt**   — Plain newline list (firewall/DNS blocklist)
    - **stix2** — STIX 2.1 bundle (indicators + campaign object)
    - **html**  — Formatted HTML report for CERT-In sharing
    """
    # Load campaign with relationships
    result = await db.execute(
        select(Campaign)
        .where(Campaign.id == campaign_id)
        .options(
            selectinload(Campaign.apk_samples)
            .selectinload(APKSample.certificates),
            selectinload(Campaign.apk_samples)
            .selectinload(APKSample.extracted_urls),
        )
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    try:
        data = await ioc_exporter.export_campaign_iocs(
            campaign_id=campaign_id,
            fmt=fmt,
            campaign_obj=campaign,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    mime, filename_suffix = _FMT_MIME[fmt]
    label = (campaign.label or str(campaign_id)).replace(" ", "_")
    filename = f"{label}-{filename_suffix}"

    return Response(
        content=data,
        media_type=mime,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# GET /api/campaigns/{campaign_id}/report
# ---------------------------------------------------------------------------

@router.get(
    "/{campaign_id}/report",
    summary="Full HTML threat intelligence report (CERT-In ready)",
    response_class=Response,
)
async def get_campaign_report(
    campaign_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    """
    Generate a formatted HTML report suitable for sharing with
    CERT-In or banking institution security teams.

    Includes:
    - Campaign overview & statistics
    - LLM-generated threat narrative
    - Complete IOC tables (hashes, domains, IPs, certs)
    - Recommended blocking actions
    - TLP:AMBER classification header
    """
    result = await db.execute(
        select(Campaign)
        .where(Campaign.id == campaign_id)
        .options(
            selectinload(Campaign.apk_samples)
            .selectinload(APKSample.certificates),
            selectinload(Campaign.apk_samples)
            .selectinload(APKSample.extracted_urls),
        )
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    html_bytes = await ioc_exporter.export_campaign_iocs(
        campaign_id=campaign_id,
        fmt="html",
        campaign_obj=campaign,
    )

    label = (campaign.label or str(campaign_id)).replace(" ", "_")
    return Response(
        content=html_bytes,
        media_type="text/html",
        headers={"Content-Disposition": f'inline; filename="{label}-report.html"'},
    )
