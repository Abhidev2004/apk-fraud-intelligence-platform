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
    Idempotent schema bootstrap — safe to call on every container restart.

    Strategy
    --------
    * ENUM types are created via a ``DO $$ … EXCEPTION WHEN duplicate_object``
      block — the correct PostgreSQL idiom (no IF NOT EXISTS for types).
    * Tables are created with ``create_all(checkfirst=True)`` which inspects
      existing tables and skips them.  Because ENUMs already exist this time
      the DDL succeeds cleanly.
    * Each index is created with ``CREATE INDEX IF NOT EXISTS`` in its own
      transaction so a pre-existing index causes no cascade failures.
    """
    import logging
    from sqlalchemy import inspect, text
    from app.models.base import Base  # local import to avoid circular dep

    logger = logging.getLogger(__name__)

    # ------------------------------------------------------------------
    # Helper — each DDL statement runs in its own BEGIN/COMMIT so a
    # failure on one object never aborts a sibling statement.
    # ------------------------------------------------------------------
    async def _exec_ddl(stmt: str, label: str) -> bool:
        try:
            async with engine.begin() as conn:
                await conn.execute(text(stmt))
            return True
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            if "already exists" in msg or "DuplicateTable" in msg:
                logger.debug("init_db [%s]: already exists — skipped.", label)
            else:
                logger.warning("init_db [%s]: %s", label, msg)
            return False

    # ------------------------------------------------------------------
    # 1. Log existing tables (diagnostic aid)
    # ------------------------------------------------------------------
    async with engine.connect() as conn:
        existing: set[str] = set(
            await conn.run_sync(lambda c: inspect(c).get_table_names())
        )
    logger.info("init_db: existing tables (%d): %s", len(existing), sorted(existing))

    # ------------------------------------------------------------------
    # 2. Idempotent ENUM creation via DO $$ block
    #    PostgreSQL has no "CREATE TYPE IF NOT EXISTS" — this is the
    #    official workaround.
    # ------------------------------------------------------------------
    seen_enums: set[str] = set()
    for table in Base.metadata.sorted_tables:
        for col in table.columns:
            col_type = col.type
            if hasattr(col_type, "name") and hasattr(col_type, "enums"):
                enum_name: str = col_type.name
                if enum_name in seen_enums:
                    continue
                seen_enums.add(enum_name)
                enum_vals = ", ".join(f"'{v}'" for v in col_type.enums)
                await _exec_ddl(
                    (
                        f"DO $$ BEGIN "
                        f"CREATE TYPE {enum_name} AS ENUM ({enum_vals}); "
                        f"EXCEPTION WHEN duplicate_object THEN NULL; "
                        f"END $$"
                    ),
                    f"ENUM:{enum_name}",
                )

    # ------------------------------------------------------------------
    # 3. Create all tables (ENUMs exist now, so this should succeed)
    #    checkfirst=True makes SQLAlchemy inspect before issuing DDL.
    # ------------------------------------------------------------------
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all, checkfirst=True)
        logger.info("init_db: all tables created / verified.")
    except Exception as exc:
        logger.error(
            "init_db: create_all failed (%s) — retrying table-by-table.", exc
        )
        # Per-table fallback so one bad table doesn't block the rest
        from sqlalchemy.schema import CreateTable          # noqa: PLC0415
        from sqlalchemy.dialects import postgresql as pg   # noqa: PLC0415
        for table in Base.metadata.sorted_tables:
            if table.name in existing:
                continue
            ddl_str = str(CreateTable(table).compile(dialect=pg.dialect())).strip()
            if await _exec_ddl(ddl_str, f"TABLE:{table.name}"):
                logger.info("init_db: created table %s.", table.name)

    # ------------------------------------------------------------------
    # 4. Idempotent index creation — one transaction per index
    # ------------------------------------------------------------------
    for table in Base.metadata.sorted_tables:
        for index in table.indexes:
            cols = ", ".join(c.name for c in index.columns)
            unique = "UNIQUE " if index.unique else ""
            await _exec_ddl(
                f"CREATE {unique}INDEX IF NOT EXISTS {index.name} ON {table.name} ({cols})",
                f"INDEX:{index.name}",
            )

    logger.info("init_db: schema bootstrap complete.")


async def close_db() -> None:
    """Dispose the connection pool — call on application shutdown."""
    await engine.dispose()
