"""
url.py — Extracted URL model.

Each row represents a URL (C2, download, phishing, etc.) extracted from
a specific APK during static analysis, plus optional threat-intel enrichment.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import INET, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPKMixin

URLType = Enum(
    "c2", "download", "phishing", "api", "unknown",
    name="url_type_enum",
)


class ExtractedURL(UUIDPKMixin, Base):
    """
    URL extracted from an APK's code, resources, or manifest.

    Indexes
    -------
    * apk_id      — join from APK detail page
    * domain      — cross-APK domain grouping / blocklist lookup
    * url_type    — filter C2 / phishing in dashboards
    * is_known_phishing — fast positive filter
    """

    __tablename__ = "extracted_urls"
    __table_args__ = (
        Index("ix_extracted_urls_apk_id", "apk_id"),
        Index("ix_extracted_urls_url_type", "url_type"),
        Index("ix_extracted_urls_is_known_phishing", "is_known_phishing"),
    )

    # ── Parent APK ────────────────────────────────────────────────────────────
    apk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("apk_samples.id", ondelete="CASCADE"),
        nullable=False,
    )

    # ── URL data ──────────────────────────────────────────────────────────────
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
        comment="Extracted FQDN for group queries",
    )
    ip_address: Mapped[str | None] = mapped_column(
        INET,
        nullable=True,
        comment="Resolved IP (PostgreSQL INET type, supports IPv4 + IPv6)",
    )

    # ── Classification ────────────────────────────────────────────────────────
    url_type: Mapped[str] = mapped_column(
        URLType,
        nullable=False,
        default="unknown",
        server_default="unknown",
    )

    # ── Threat-intel enrichment ───────────────────────────────────────────────
    abuse_score: Mapped[int | None] = mapped_column(
        Integer, nullable=True, comment="AbuseIPDB confidence score 0–100"
    )
    is_known_phishing: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False
    )
    virustotal_detections: Mapped[int | None] = mapped_column(
        Integer, nullable=True, comment="VT positives / total engines"
    )
    urlscan_uuid: Mapped[str | None] = mapped_column(
        String(50), nullable=True, comment="URLScan.io result UUID"
    )
    enriched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    apk: Mapped["APKSample"] = relationship(  # noqa: F821
        "APKSample", back_populates="extracted_urls"
    )

    def __repr__(self) -> str:
        return (
            f"<ExtractedURL id={self.id} domain={self.domain!r} "
            f"type={self.url_type!r}>"
        )
