"""
alert.py — Analyst alert model.

Alerts are surface-level notifications raised by automated detection rules
or manual analyst triage. They can reference an APK, a campaign, or neither.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, Index, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPKMixin

AlertSeverity = Enum(
    "INFO", "MEDIUM", "HIGH", "CRITICAL",
    name="alert_severity_enum",
)


class Alert(UUIDPKMixin, Base):
    """
    Analyst-facing alert raised by detection rules or the triage pipeline.

    Indexes
    -------
    * alert_type           — filter by detection rule category
    * severity             — dashboard priority queues
    * is_acknowledged      — unacknowledged alert count in nav badge
    * related_apk_id       — APK detail-page alert list
    * related_campaign_id  — campaign detail-page alert list
    * created_at           — time-range queries
    """

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_alert_type", "alert_type"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_is_acknowledged", "is_acknowledged"),
        Index("ix_alerts_related_apk_id", "related_apk_id"),
        Index("ix_alerts_related_campaign_id", "related_campaign_id"),
        Index("ix_alerts_created_at", "created_at"),
    )

    # ── Classification ────────────────────────────────────────────────────────
    alert_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        comment="Rule that fired: 'new_c2', 'known_malicious_cert', 'campaign_spike', …",
    )
    severity: Mapped[str] = mapped_column(
        AlertSeverity, nullable=False, default="INFO", server_default="INFO"
    )

    # ── Content ───────────────────────────────────────────────────────────────
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ── Relations (nullable — alert may be platform-wide) ─────────────────────
    related_apk_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("apk_samples.id", ondelete="SET NULL"),
        nullable=True,
    )
    related_campaign_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ── State ─────────────────────────────────────────────────────────────────
    is_acknowledged: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    related_apk: Mapped["APKSample | None"] = relationship(  # noqa: F821
        "APKSample",
        back_populates="alerts",
        foreign_keys=[related_apk_id],
    )
    related_campaign: Mapped["Campaign | None"] = relationship(  # noqa: F821
        "Campaign",
        back_populates="alerts",
        foreign_keys=[related_campaign_id],
    )

    def __repr__(self) -> str:
        return (
            f"<Alert id={self.id} type={self.alert_type!r} "
            f"severity={self.severity!r} ack={self.is_acknowledged}>"
        )
