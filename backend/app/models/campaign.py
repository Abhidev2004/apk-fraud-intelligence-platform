"""
campaign.py — Campaign model.

A campaign groups related APK samples that share targeting behaviour,
icon similarity, TLSH proximity, or certificate lineage.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPKMixin

CampaignStatus = Enum(
    "active", "dormant", "disrupted",
    name="campaign_status_enum",
)


class Campaign(UUIDPKMixin, TimestampMixin, Base):
    """
    Threat campaign — aggregation of related malicious APKs.

    Indexes
    -------
    * label            — unique constraint doubles as index; common filter
    * status           — dashboard / queue queries filter by status
    * first_seen       — time-range scans
    """

    __tablename__ = "campaigns"
    __table_args__ = (
        Index("ix_campaigns_status", "status"),
        Index("ix_campaigns_first_seen", "first_seen"),
    )

    # ── Identity ─────────────────────────────────────────────────────────────
    label: Mapped[str | None] = mapped_column(
        String(100), unique=True, nullable=True, comment="Human-readable campaign tag"
    )

    # ── Targeting ─────────────────────────────────────────────────────────────
    targeted_brands: Mapped[list | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Array of brand names targeted by this campaign",
    )

    # ── Statistics (denormalized) ─────────────────────────────────────────────
    apk_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0",
        comment="Number of APKs attributed to this campaign",
    )

    # ── Timeline ─────────────────────────────────────────────────────────────
    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── Status ────────────────────────────────────────────────────────────────
    status: Mapped[str | None] = mapped_column(
        CampaignStatus,
        nullable=True,
        default="active",
        server_default="active",
    )

    # ── Similarity ───────────────────────────────────────────────────────────
    tlsh_centroid: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="TLSH hash of the campaign centroid APK",
    )

    # ── LLM-generated narrative ───────────────────────────────────────────────
    summary: Mapped[str | None] = mapped_column(
        Text, nullable=True, comment="LLM-generated threat narrative"
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    apk_samples: Mapped[list["APKSample"]] = relationship(  # noqa: F821
        "APKSample",
        back_populates="campaign",
        lazy="select",
    )
    alerts: Mapped[list["Alert"]] = relationship(  # noqa: F821
        "Alert",
        back_populates="related_campaign",
        lazy="select",
        foreign_keys="Alert.related_campaign_id",
    )

    def __repr__(self) -> str:
        return f"<Campaign id={self.id} label={self.label!r} status={self.status!r}>"
