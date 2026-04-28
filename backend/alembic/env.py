"""
alembic/env.py — Async Alembic environment configuration.

Key design decisions
--------------------
1. DATABASE_URL is read from the environment (or .env file) so no credentials
   appear in version-controlled files.
2. We use run_async_migrations() with AsyncEngine because our models use
   asyncpg — the synchronous engine path is NOT used.
3. target_metadata is set to Base.metadata so `alembic revision --autogenerate`
   can diff the current DB schema against our ORM models.
4. compare_type=True — detect column type changes (e.g. VARCHAR length bumps).
5. include_schemas=False — single schema (public); set True if you add schemas.
"""
from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context

# ── Load all models so their tables are in Base.metadata ─────────────────────
# This import MUST happen before target_metadata is assigned.
from app.models import Base  # noqa: F401 — side-effect import registers tables

# ── Alembic Config object ─────────────────────────────────────────────────────
config = context.config

# ── Logging ───────────────────────────────────────────────────────────────────
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# ── Target metadata ───────────────────────────────────────────────────────────
target_metadata = Base.metadata

# ── Override sqlalchemy.url from environment ──────────────────────────────────
# Supports both direct env var and .env file via python-dotenv (loaded by
# pydantic-settings when app.core.settings is imported above via models).
_db_url = os.environ.get("DATABASE_URL")
if _db_url:
    # asyncpg dialect string required by async engine
    config.set_main_option("sqlalchemy.url", _db_url)


# =============================================================================
# Migration helpers
# =============================================================================

def run_migrations_offline() -> None:
    """
    Emit SQL to stdout without a live DB connection.

    Useful for generating migration scripts to review before applying.
    Run with: alembic upgrade head --sql
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        # Render ENUMs as CREATE TYPE statements
        include_schemas=False,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Create an async engine and run migrations inside a sync shim."""
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,   # single-use connection for migrations
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Entry point for `alembic upgrade` / `alembic downgrade`."""
    asyncio.run(run_async_migrations())


# ── Dispatch ──────────────────────────────────────────────────────────────────
if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
