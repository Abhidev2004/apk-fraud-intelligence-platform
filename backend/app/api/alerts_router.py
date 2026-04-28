"""
alerts_router.py — Alert list and acknowledge endpoints.

Endpoints
---------
GET /api/alerts                  — paginated list, filter by severity / acknowledged
PUT /api/alerts/{id}/acknowledge — mark an alert as acknowledged
"""
from __future__ import annotations

import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AlertSchema,
    ApiResponse,
    PaginatedResponse,
    PaginationMeta,
)
from app.core.database import get_db
from app.models.alert import Alert

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


def _alert_to_schema(a: Alert) -> AlertSchema:
    return AlertSchema(
        id=a.id,
        alert_type=a.alert_type,
        severity=a.severity,
        title=a.title,
        description=a.description,
        related_apk_id=a.related_apk_id,
        related_campaign_id=a.related_campaign_id,
        is_acknowledged=a.is_acknowledged,
        created_at=a.created_at,
    )


# ---------------------------------------------------------------------------
# GET /api/alerts
# ---------------------------------------------------------------------------

@router.get(
    "",
    response_model=ApiResponse[PaginatedResponse[AlertSchema]],
    summary="List alerts with severity and acknowledged filters",
)
async def list_alerts(
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: str | None = Query(default=None, description="INFO | MEDIUM | HIGH | CRITICAL"),
    acknowledged: bool | None = Query(default=None, description="Filter by acknowledged state"),
    alert_type: str | None = Query(default=None),
) -> ApiResponse[PaginatedResponse[AlertSchema]]:
    q = select(Alert).order_by(Alert.created_at.desc())

    if severity:
        q = q.where(Alert.severity == severity.upper())
    if acknowledged is not None:
        q = q.where(Alert.is_acknowledged == acknowledged)
    if alert_type:
        q = q.where(Alert.alert_type == alert_type)

    total = await db.scalar(select(func.count()).select_from(q.subquery())) or 0
    result = await db.execute(q.offset((page - 1) * page_size).limit(page_size))
    items = [_alert_to_schema(a) for a in result.scalars()]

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
# PUT /api/alerts/{id}/acknowledge
# ---------------------------------------------------------------------------

@router.put(
    "/{alert_id}/acknowledge",
    response_model=ApiResponse[AlertSchema],
    summary="Acknowledge an alert",
)
async def acknowledge_alert(
    alert_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[AlertSchema]:
    alert: Alert | None = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    alert.is_acknowledged = True
    await db.flush()

    return ApiResponse.ok(_alert_to_schema(alert))
