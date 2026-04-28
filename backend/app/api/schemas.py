"""
schemas.py — Shared Pydantic response/request models.

All API endpoints return an ``ApiResponse[T]`` envelope::

    {"success": true,  "data": <T>,    "error": null}
    {"success": false, "data": null,   "error": {"code": "...", "message": "..."}}

This gives the frontend a single shape to parse regardless of endpoint.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------

class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] | None = None


class ApiResponse(BaseModel, Generic[T]):
    success: bool
    data: T | None = None
    error: ErrorDetail | None = None

    @classmethod
    def ok(cls, data: T) -> "ApiResponse[T]":
        return cls(success=True, data=data)

    @classmethod
    def fail(cls, code: str, message: str, details: dict | None = None) -> "ApiResponse[None]":
        return cls(success=False, error=ErrorDetail(code=code, message=message, details=details))


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

class PaginationMeta(BaseModel):
    page: int
    page_size: int
    total: int
    total_pages: int


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    pagination: PaginationMeta


# ---------------------------------------------------------------------------
# APK schemas
# ---------------------------------------------------------------------------

class APKUploadResponse(BaseModel):
    job_id: str
    apk_id: uuid.UUID
    sha256: str
    status: str          # "queued" | "duplicate"
    message: str


class APKStatusResponse(BaseModel):
    sha256: str
    job_id: str | None
    status: str          # pending | analyzing | complete | failed
    progress_pct: int    # 0-100
    current_stage: str   # "upload" | "static_analysis" | "enrichment" | "scoring"
    started_at: datetime | None = None
    completed_at: datetime | None = None


class RiskFactorSchema(BaseModel):
    factor_type: str
    description: str | None
    score_contribution: float
    evidence: dict[str, Any] | None


class APKReportResponse(BaseModel):
    id: uuid.UUID
    sha256: str
    sha1: str | None
    md5: str | None
    file_name: str | None
    package_name: str | None
    app_name: str | None
    version_name: str | None
    version_code: int | None
    file_size: int | None
    analysis_status: str
    risk_score: float | None
    risk_level: str | None
    campaign_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    risk_factors: list[RiskFactorSchema] = []


class APKListItem(BaseModel):
    id: uuid.UUID
    sha256: str
    package_name: str | None
    app_name: str | None
    risk_score: float | None
    risk_level: str | None
    analysis_status: str
    campaign_id: uuid.UUID | None
    created_at: datetime


class APKExplainResponse(BaseModel):
    sha256: str
    summary: str
    cached: bool
    generated_at: datetime


# ---------------------------------------------------------------------------
# Campaign schemas
# ---------------------------------------------------------------------------

class CampaignListItem(BaseModel):
    id: uuid.UUID
    label: str | None
    status: str | None
    apk_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    targeted_brands: list[str] | None


class CampaignDetail(CampaignListItem):
    tlsh_centroid: str | None
    summary: str | None
    apks: list[APKListItem] = []


class ReclusterResponse(BaseModel):
    job_id: str
    message: str


# ---------------------------------------------------------------------------
# Alert schemas
# ---------------------------------------------------------------------------

class AlertSchema(BaseModel):
    id: uuid.UUID
    alert_type: str
    severity: str
    title: str
    description: str | None
    related_apk_id: uuid.UUID | None
    related_campaign_id: uuid.UUID | None
    is_acknowledged: bool
    created_at: datetime


class AlertListResponse(BaseModel):
    items: list[AlertSchema]
    pagination: PaginationMeta


# ---------------------------------------------------------------------------
# Graph schemas
# ---------------------------------------------------------------------------

class GraphNode(BaseModel):
    labels: list[str]
    properties: dict[str, Any]


class GraphRelationship(BaseModel):
    type: str
    properties: dict[str, Any]


class GraphResponse(BaseModel):
    anchor: dict[str, Any]
    nodes: list[GraphNode]
    relationships: list[GraphRelationship]


# ---------------------------------------------------------------------------
# Health schemas
# ---------------------------------------------------------------------------

class ServiceStatus(BaseModel):
    ok: bool
    latency_ms: float | None = None
    detail: str | None = None


class HealthResponse(BaseModel):
    status: str          # "healthy" | "degraded" | "unhealthy"
    version: str
    services: dict[str, ServiceStatus]
