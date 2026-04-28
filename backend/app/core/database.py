"""
database.py — Async SQLAlchemy engine + FastAPI dependency.

Pool strategy
-------------
* pool_size=10      — baseline persistent connections (one per Uvicorn worker)
* max_overflow=20   — burst headroom (total cap = 30 connections)
* pool_timeout=30   — seconds to wait for a connection before raising
* pool_recycle=1800 — recycle idle connections every 30 min (avoids PG "idle-in-
                      transaction" timeouts and load-balancer drops)
* pool_pre_ping=True — issue a lightweight "SELECT 1" before handing out a
                       recycled connection so broken sockets are discarded early
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.settings import settings

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,          # SQL logging in dev; off in prod
    pool_size=10,
    max_overflow=20,
    pool_timeout=30,
    pool_recycle=1800,
    pool_pre_ping=True,
)

# ---------------------------------------------------------------------------
# Session factory
# ---------------------------------------------------------------------------
AsyncSessionLocal: async_sessionmaker[AsyncSession] = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,   # avoid lazy-load errors after commit
    autoflush=False,
    autocommit=False,
)

# ---------------------------------------------------------------------------
# Context-manager helper (useful outside FastAPI, e.g. Celery tasks)
# ---------------------------------------------------------------------------
@contextlib.asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Async context manager that yields a session and handles commit/rollback."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# ---------------------------------------------------------------------------
# FastAPI dependency
# ---------------------------------------------------------------------------
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    Yield a transactional AsyncSession per request.

    Usage::

        @router.get("/apks")
        async def list_apks(db: DB) -> list[APKSampleSchema]:
            result = await db.execute(select(APKSample))
            return result.scalars().all()
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# Convenience type alias for route signatures
DB = Annotated[AsyncSession, Depends(get_db)]


# ---------------------------------------------------------------------------
# Application-lifecycle helpers (call from FastAPI lifespan)
# ---------------------------------------------------------------------------
async def init_db() -> None:
    """
    Create all tables if they don't exist yet (dev / test convenience).
    In production use Alembic migrations instead.
    """
    from app.models.base import Base  # local import to avoid circular dep

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def close_db() -> None:
    """Dispose the connection pool — call on application shutdown."""
    await engine.dispose()
