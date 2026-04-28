"""
base.py — Declarative base and reusable mixins.

All application models inherit from Base and optionally TimestampMixin.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """
    Project-wide declarative base.

    Using the 2.0-style DeclarativeBase gives us full type-checked Mapped[]
    annotations and removes the need for a separate metadata object.
    """
    pass


class UUIDPKMixin:
    """UUID primary-key column — include first in every model."""

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=func.gen_random_uuid(),
    )


class TimestampMixin:
    """
    Automatic created_at / updated_at timestamps.

    * created_at — set once on INSERT via server_default; never changes.
    * updated_at — kept in sync by SQLAlchemy's onupdate hook (no DB trigger
      required, but you may add one via Alembic if preferred).
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=utcnow,
    )
