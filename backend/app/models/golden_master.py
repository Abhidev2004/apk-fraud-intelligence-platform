"""
golden_master.py — Legitimate app registry (golden master).

Reference records for known-good apps scraped from the Play Store.
Used to detect icon/package impersonation by comparing incoming APKs
against these canonical fingerprints.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDPKMixin


class GoldenMaster(UUIDPKMixin, Base):
    """
    Canonical fingerprint of a legitimate app from the Google Play Store.

    Indexes
    -------
    * brand_name    — filter by targeted brand in icon-similarity lookups
    * package_name  — unique + index for exact package impersonation checks
    * sha256_official — hash comparison against ingested APKs
    """

    __tablename__ = "golden_master"
    __table_args__ = (
        Index("ix_golden_master_brand_name", "brand_name"),
        Index("ix_golden_master_sha256_official", "sha256_official"),
    )

    # ── Identity ─────────────────────────────────────────────────────────────
    brand_name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment="Brand / organization this app represents",
    )
    package_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
        comment="Official Android package name (e.g. com.google.android.gm)",
    )

    # ── Fingerprints ──────────────────────────────────────────────────────────
    icon_phash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        comment="Perceptual hash of the official app icon (for visual similarity)",
    )
    sha256_official: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        comment="SHA-256 of the official Play Store APK",
    )

    # ── Source ────────────────────────────────────────────────────────────────
    play_store_url: Mapped[str | None] = mapped_column(
        String(500), nullable=True
    )

    # ── Metadata ──────────────────────────────────────────────────────────────
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        comment="When this golden-master entry was added to the registry",
    )

    def __repr__(self) -> str:
        return (
            f"<GoldenMaster brand={self.brand_name!r} "
            f"package={self.package_name!r}>"
        )
