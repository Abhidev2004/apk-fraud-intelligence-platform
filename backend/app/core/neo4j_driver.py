"""
neo4j_driver.py — Async Neo4j driver setup with connection pooling.

Design notes
------------
* Uses the official ``neo4j`` async driver (``AsyncGraphDatabase``).
* A single ``AsyncDriver`` instance is created at application start and reused
  for the entire process lifetime — the driver manages its own connection pool
  internally (controlled by ``max_connection_pool_size``).
* ``get_neo4j_session()`` yields an ``AsyncSession`` scoped to a single request
  or Celery task and rolls back on error.
* ``Neo4jDB`` is a FastAPI ``Annotated`` dependency alias identical in style to
  the ``DB`` alias in database.py.

Pool settings
-------------
* max_connection_pool_size=50  — default is 100; 50 is plenty for typical
                                  analyst API traffic plus Celery workers.
* connection_timeout=15        — seconds before raising ``ServiceUnavailable``.
* max_transaction_retry_time=30 — driver-level retry budget for transient
                                   errors (deadlocks, leader elections).
* keep_alive=True              — TCP keepalive on Bolt sockets.

Routing
-------
``AsyncGraphDatabase.driver()`` accepts a Bolt URI and works with both single
instances (``bolt://``) and causal clusters (``neo4j://``).  The URI is read
from ``settings.NEO4J_URI`` so the same code works in both topologies.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends
from neo4j import AsyncDriver, AsyncGraphDatabase, AsyncSession

from app.core.settings import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level driver singleton
# ---------------------------------------------------------------------------
# Initialised by init_neo4j() at application startup; set to None on teardown.
_driver: AsyncDriver | None = None


def get_driver() -> AsyncDriver:
    """Return the live driver, raising RuntimeError if not yet initialised."""
    if _driver is None:
        raise RuntimeError(
            "Neo4j driver is not initialised. "
            "Call init_neo4j() during application startup."
        )
    return _driver


# ---------------------------------------------------------------------------
# Lifecycle helpers (call from FastAPI lifespan or Celery worker boot)
# ---------------------------------------------------------------------------

async def init_neo4j() -> None:
    """
    Instantiate the async driver and verify connectivity.

    Call this once during application startup before serving any requests.
    """
    global _driver

    logger.info("Connecting to Neo4j at %s …", settings.NEO4J_URI)
    _driver = AsyncGraphDatabase.driver(
        settings.NEO4J_URI,
        auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        max_connection_pool_size=50,
        connection_timeout=15,
        max_transaction_retry_time=30,
        keep_alive=True,
    )
    # Eager connectivity check — fails fast if Neo4j is unreachable
    await _driver.verify_connectivity()
    logger.info("Neo4j connection established.")


async def close_neo4j() -> None:
    """
    Close all pooled Bolt connections.

    Call this during application shutdown to allow in-flight queries to
    complete before the process exits.
    """
    global _driver
    if _driver is not None:
        logger.info("Closing Neo4j driver …")
        await _driver.close()
        _driver = None
        logger.info("Neo4j driver closed.")


# ---------------------------------------------------------------------------
# Session factory — context manager (Celery tasks, scripts)
# ---------------------------------------------------------------------------

@contextlib.asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """
    Async context manager yielding a Neo4j ``AsyncSession``.

    Commits implicitly when the block exits normally; the session is always
    closed regardless of outcome.

    Usage::

        async with get_session() as session:
            await session.run("MERGE (a:APK {sha256: $sha256})", sha256=sha256)
    """
    driver = get_driver()
    async with driver.session(database="neo4j") as session:
        yield session


# ---------------------------------------------------------------------------
# FastAPI dependency
# ---------------------------------------------------------------------------

async def get_neo4j() -> AsyncGenerator[AsyncSession, None]:
    """
    Yield a Neo4j ``AsyncSession`` for the duration of a single HTTP request.

    Usage::

        @router.get("/graph/{sha256}")
        async def get_graph(sha256: str, neo4j: Neo4jDB) -> dict:
            return await graph_service.get_apk_full_graph(neo4j, sha256)
    """
    driver = get_driver()
    async with driver.session(database="neo4j") as session:
        yield session


# Convenience type alias for FastAPI route signatures
Neo4jDB = Annotated[AsyncSession, Depends(get_neo4j)]
