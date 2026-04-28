"""
apk_sample.py — Core APK sample model.

Central entity for every APK ingested into the platform.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPKMixin

AnalysisStatus = Enum(
    "pending", "analyzing", "complete", "failed",
    name="analysis_status_enum",
)

RiskLevel = Enum(
    "LOW", "MEDIUM", "HIGH", "CRITICAL",
    name="risk_level_enum",
)


class APKSample(UUIDPKMixin, TimestampMixin, Base):
    """
    Represents a unique APK binary ingested into the platform.

    Indexes
    -------
    * sha256        — unique + index (primary deduplication key)
    * package_name  — common filter / grouping
    * analysis_status — queue drain queries
    * risk_level    — dashboard priority queries
    * campaign_id   — join to campaign without full scan
    * created_at    — time-range dashboards
    """

    __tablename__ = "apk_samples"
    __table_args__ = (
        Index("ix_apk_samples_package_name", "package_name"),
        Index("ix_apk_samples_analysis_status", "analysis_status"),
        Index("ix_apk_samples_risk_level", "risk_level"),
        Index("ix_apk_samples_campaign_id", "campaign_id"),
        Index("ix_apk_samples_created_at", "created_at"),
    )

    # ── Hashes ────────────────────────────────────────────────────────────────
    sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
        comment="SHA-256 hex digest — primary deduplication key",
    )
    sha1: Mapped[str | None] = mapped_column(String(40), nullable=True)
    md5: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # ── Fuzzy / Perceptual hashes (populated by DeepAnalysisService) ─────────
    tlsh_hash: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        index=True,
        comment="TLSH locality-sensitive hash for campaign clustering",
    )
    icon_phash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        comment="Perceptual hash of the app icon for brand impersonation detection",
    )

    # ── Analysis results blob (Androguard code features for ML) ───────────────
    analysis_results: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Androguard code features: class_names, permissions, api_calls",
    )

    # ── Identity ─────────────────────────────────────────────────────────────
    file_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    app_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_name: Mapped[str | None] = mapped_column(String(50), nullable=True)
    version_code: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # ── Storage ───────────────────────────────────────────────────────────────
    file_size: Mapped[int | None] = mapped_column(
        BigInteger, nullable=True, comment="File size in bytes"
    )
    minio_path: Mapped[str | None] = mapped_column(
        String(500), nullable=True, comment="MinIO object key (bucket/path)"
    )

    # ── Analysis state ────────────────────────────────────────────────────────
    analysis_status: Mapped[str] = mapped_column(
        AnalysisStatus,
        nullable=False,
        default="pending",
        server_default="pending",
    )

    # ── Risk ─────────────────────────────────────────────────────────────────
    risk_score: Mapped[float | None] = mapped_column(
        Float, nullable=True, comment="Composite risk score 0.0–100.0"
    )
    risk_level: Mapped[str | None] = mapped_column(
        RiskLevel, nullable=True
    )

    # ── Campaign FK ───────────────────────────────────────────────────────────
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    campaign: Mapped["Campaign | None"] = relationship(  # noqa: F821
        "Campaign", back_populates="apk_samples"
    )
    apk_certificates: Mapped[list["APKCertificate"]] = relationship(  # noqa: F821
        "APKCertificate", back_populates="apk", cascade="all, delete-orphan"
    )
    certificates: Mapped[list["Certificate"]] = relationship(  # noqa: F821
        "Certificate",
        secondary="apk_certificates",
        back_populates="apk_samples",
        viewonly=True,
    )
    extracted_urls: Mapped[list["ExtractedURL"]] = relationship(  # noqa: F821
        "ExtractedURL", back_populates="apk", cascade="all, delete-orphan"
    )
    risk_factors: Mapped[list["RiskFactor"]] = relationship(  # noqa: F821
        "RiskFactor", back_populates="apk", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(  # noqa: F821
        "Alert",
        back_populates="related_apk",
        lazy="select",
        foreign_keys="Alert.related_apk_id",
    )

    def __repr__(self) -> str:
        return (
            f"<APKSample id={self.id} sha256={self.sha256[:12]}… "
            f"status={self.analysis_status!r}>"
        )
