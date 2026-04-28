"""
certificate.py — X.509 certificate model and APK ↔ Certificate join table.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPKMixin


class Certificate(UUIDPKMixin, Base):
    """
    Unique X.509 signing certificate observed across ingested APKs.

    Indexes
    -------
    * sha1     — unique constraint + index (primary dedup key for certs)
    * is_known_malicious — fast filter for blocklist lookups
    * is_self_signed     — filter for risky certs
    """

    __tablename__ = "certificates"
    __table_args__ = (
        Index("ix_certificates_is_known_malicious", "is_known_malicious"),
        Index("ix_certificates_is_self_signed", "is_self_signed"),
    )

    # ── Hashes ────────────────────────────────────────────────────────────────
    sha1: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
        unique=True,
        index=True,
        comment="SHA-1 fingerprint — canonical cert identifier",
    )
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # ── Subject / Issuer ──────────────────────────────────────────────────────
    subject_cn: Mapped[str | None] = mapped_column(
        String(255), nullable=True, comment="Subject Common Name"
    )
    issuer_cn: Mapped[str | None] = mapped_column(
        String(255), nullable=True, comment="Issuer Common Name"
    )

    # ── Validity window ───────────────────────────────────────────────────────
    valid_from: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    valid_to: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── Flags ─────────────────────────────────────────────────────────────────
    is_self_signed: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False
    )
    is_known_malicious: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # ── Telemetry ─────────────────────────────────────────────────────────────
    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    apk_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
        comment="Denormalized count of APKs signed with this cert",
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    apk_certificates: Mapped[list["APKCertificate"]] = relationship(
        "APKCertificate", back_populates="certificate", cascade="all, delete-orphan"
    )
    apk_samples: Mapped[list["APKSample"]] = relationship(  # noqa: F821
        "APKSample",
        secondary="apk_certificates",
        back_populates="certificates",
        viewonly=True,
    )

    def __repr__(self) -> str:
        return (
            f"<Certificate sha1={self.sha1} "
            f"subject={self.subject_cn!r} malicious={self.is_known_malicious}>"
        )


class APKCertificate(Base):
    """
    Many-to-many join table: APKSample ↔ Certificate.

    An APK can be signed with multiple certs (e.g. v1 + v2 schemes), and
    the same cert may appear across many APKs from the same threat actor.
    """

    __tablename__ = "apk_certificates"
    __table_args__ = (
        PrimaryKeyConstraint("apk_id", "cert_id", name="pk_apk_certificates"),
    )

    apk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("apk_samples.id", ondelete="CASCADE"),
        nullable=False,
    )
    cert_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("certificates.id", ondelete="CASCADE"),
        nullable=False,
    )

    # ── Relationships ─────────────────────────────────────────────────────────
    apk: Mapped["APKSample"] = relationship(  # noqa: F821
        "APKSample", back_populates="apk_certificates"
    )
    certificate: Mapped[Certificate] = relationship(
        "Certificate", back_populates="apk_certificates"
    )

    def __repr__(self) -> str:
        return f"<APKCertificate apk={self.apk_id} cert={self.cert_id}>"
