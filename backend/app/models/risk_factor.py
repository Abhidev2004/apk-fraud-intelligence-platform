"""
risk_factor.py — Individual risk-factor breakdown per APK.

Each row explains one specific reason why an APK received risk points,
enabling transparent, auditable risk scoring.
"""
from __future__ import annotations

import uuid

from sqlalchemy import Float, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPKMixin


class RiskFactor(UUIDPKMixin, Base):
    """
    A single scored reason contributing to an APK's overall risk score.

    Indexes
    -------
    * apk_id      — detail-page join
    * factor_type — aggregate queries ("how many APKs trigger permission X?")
    """

    __tablename__ = "risk_factors"
    __table_args__ = (
        Index("ix_risk_factors_apk_id", "apk_id"),
        Index("ix_risk_factors_factor_type", "factor_type"),
    )

    # ── Parent APK ────────────────────────────────────────────────────────────
    apk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("apk_samples.id", ondelete="CASCADE"),
        nullable=False,
    )

    # ── Factor detail ─────────────────────────────────────────────────────────
    factor_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        comment="Category: 'dangerous_permission', 'c2_url', 'malicious_cert', …",
    )
    description: Mapped[str | None] = mapped_column(
        Text, nullable=True, comment="Human-readable explanation"
    )
    score_contribution: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.0,
        server_default="0.0",
        comment="Points added to the APK's composite risk score",
    )
    evidence: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
        comment="Structured evidence payload (permissions list, URL match, etc.)",
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    apk: Mapped["APKSample"] = relationship(  # noqa: F821
        "APKSample", back_populates="risk_factors"
    )

    def __repr__(self) -> str:
        return (
            f"<RiskFactor type={self.factor_type!r} "
            f"score={self.score_contribution} apk={self.apk_id}>"
        )
