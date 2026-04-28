"""
golden_master_router.py — Golden-master (legitimate app registry) endpoints.

Endpoints
---------
GET    /api/golden-master          — paginated list, filter by brand
POST   /api/golden-master          — add a new legitimate app record
POST   /api/golden-master/add      — alias for POST / (explicit path)
POST   /api/golden-master/seed     — bulk-seed with known Indian banking apps
GET    /api/golden-master/{id}     — single record by UUID
DELETE /api/golden-master/{id}     — remove a record
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import ApiResponse, PaginatedResponse, PaginationMeta
from app.core.database import get_db
from app.models.golden_master import GoldenMaster

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/golden-master", tags=["Golden Master"])


# ---------------------------------------------------------------------------
# Schemas (local — simple enough to keep inline)
# ---------------------------------------------------------------------------

class GoldenMasterItem(BaseModel):
    id: uuid.UUID
    brand_name: str
    package_name: str
    icon_phash: str | None
    sha256_official: str | None
    play_store_url: str | None
    added_at: datetime


class GoldenMasterCreate(BaseModel):
    brand_name: str
    package_name: str
    icon_phash: str | None = None
    sha256_official: str | None = None
    play_store_url: str | None = None


def _to_item(g: GoldenMaster) -> GoldenMasterItem:
    return GoldenMasterItem(
        id=g.id,
        brand_name=g.brand_name,
        package_name=g.package_name,
        icon_phash=g.icon_phash,
        sha256_official=g.sha256_official,
        play_store_url=g.play_store_url,
        added_at=g.added_at,
    )


async def _upsert_entry(db: AsyncSession, data: dict) -> tuple[GoldenMaster, bool]:
    """Insert or skip-if-exists. Returns (entry, created: bool)."""
    existing = await db.scalar(
        select(GoldenMaster).where(GoldenMaster.package_name == data["package_name"])
    )
    if existing:
        return existing, False
    entry = GoldenMaster(
        brand_name=data["brand_name"],
        package_name=data["package_name"],
        icon_phash=data.get("icon_phash"),
        sha256_official=data.get("sha256_official"),
        play_store_url=data.get("play_store_url"),
        added_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    await db.flush()
    return entry, True


# ---------------------------------------------------------------------------
# GET /api/golden-master
# ---------------------------------------------------------------------------

@router.get(
    "",
    response_model=ApiResponse[PaginatedResponse[GoldenMasterItem]],
    summary="List golden-master entries",
)
async def list_golden_master(
    db: Annotated[AsyncSession, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    brand_name: str | None = Query(default=None),
    package_name: str | None = Query(default=None),
) -> ApiResponse[PaginatedResponse[GoldenMasterItem]]:
    q = select(GoldenMaster).order_by(GoldenMaster.brand_name.asc())

    if brand_name:
        q = q.where(GoldenMaster.brand_name.ilike(f"%{brand_name}%"))
    if package_name:
        q = q.where(GoldenMaster.package_name.ilike(f"%{package_name}%"))

    total = await db.scalar(select(func.count()).select_from(q.subquery())) or 0
    result = await db.execute(q.offset((page - 1) * page_size).limit(page_size))
    items = [_to_item(g) for g in result.scalars()]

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
# POST /api/golden-master  +  POST /api/golden-master/add (alias)
# ---------------------------------------------------------------------------

async def _create_entry(
    body: GoldenMasterCreate,
    db: AsyncSession,
) -> ApiResponse[GoldenMasterItem]:
    existing = await db.scalar(
        select(GoldenMaster).where(GoldenMaster.package_name == body.package_name)
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Package '{body.package_name}' is already registered.",
        )
    entry = GoldenMaster(
        brand_name=body.brand_name,
        package_name=body.package_name,
        icon_phash=body.icon_phash,
        sha256_official=body.sha256_official,
        play_store_url=body.play_store_url,
        added_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    await db.flush()
    return ApiResponse.ok(_to_item(entry))


@router.post(
    "",
    response_model=ApiResponse[GoldenMasterItem],
    status_code=status.HTTP_201_CREATED,
    summary="Register a new legitimate app fingerprint",
)
async def create_golden_master(
    body: GoldenMasterCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[GoldenMasterItem]:
    return await _create_entry(body, db)


@router.post(
    "/add",
    response_model=ApiResponse[GoldenMasterItem],
    status_code=status.HTTP_201_CREATED,
    summary="Register a new legitimate app fingerprint (explicit /add path)",
)
async def add_golden_master(
    body: GoldenMasterCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[GoldenMasterItem]:
    return await _create_entry(body, db)


# ---------------------------------------------------------------------------
# POST /api/golden-master/seed
# ---------------------------------------------------------------------------

@router.post(
    "/seed",
    response_model=ApiResponse[dict],
    summary="Seed golden master with known Indian banking & UPI apps",
    description=(
        "Idempotent bulk-insert of 22 verified Indian financial apps "
        "(SBI YONO, HDFC, ICICI iMobile, PhonePe, GPay, Paytm, BHIM …). "
        "Skips any package_name that already exists."
    ),
)
async def seed_golden_master(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[dict]:
    from app.services.analysis.brand_detection_service import GOLDEN_MASTER_SEED  # noqa: PLC0415

    created_count  = 0
    skipped_count  = 0
    created_brands: list[str] = []

    for seed in GOLDEN_MASTER_SEED:
        _, created = await _upsert_entry(db, seed)
        if created:
            created_count += 1
            created_brands.append(seed["brand_name"])
        else:
            skipped_count += 1

    await db.flush()

    # Refresh the brand-detection in-memory cache
    try:
        from app.services.analysis.brand_detection_service import get_brand_service  # noqa: PLC0415
        await get_brand_service().refresh_cache(db)
    except Exception as exc:
        logger.warning("Brand cache refresh after seed failed: %s", exc)

    logger.info(
        "Golden master seeded: %d created, %d skipped.", created_count, skipped_count
    )
    return ApiResponse.ok({
        "created":       created_count,
        "skipped":       skipped_count,
        "created_brands": created_brands,
    })


# ---------------------------------------------------------------------------
# GET /api/golden-master/{id}
# ---------------------------------------------------------------------------

@router.get(
    "/{entry_id}",
    response_model=ApiResponse[GoldenMasterItem],
    summary="Get a single golden-master entry",
)
async def get_golden_master(
    entry_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[GoldenMasterItem]:
    entry: GoldenMaster | None = await db.get(GoldenMaster, entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found.")
    return ApiResponse.ok(_to_item(entry))


# ---------------------------------------------------------------------------
# DELETE /api/golden-master/{id}
# ---------------------------------------------------------------------------

@router.delete(
    "/{entry_id}",
    response_model=ApiResponse[dict],
    summary="Remove a golden-master entry",
)
async def delete_golden_master(
    entry_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ApiResponse[dict]:
    entry: GoldenMaster | None = await db.get(GoldenMaster, entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found.")
    await db.delete(entry)
    return ApiResponse.ok({"deleted": str(entry_id)})






