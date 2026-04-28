"""
logging_config.py — Structured logging setup for the platform.

Uses structlog for JSON-formatted production logs and colourised console
logs in development.  Called once at application startup via configure_logging().

Output formats
--------------
  APP_ENV=development  → colourised, human-readable (structlog ConsoleRenderer)
  APP_ENV=*            → JSON (structlog JSONRenderer) — ready for log aggregators

Structlog chain
---------------
  add_log_level → TimeStamper → CallsiteParameterAdder →
  StackInfoRenderer → format_exc_info → [renderer]

Standard library logging is also reconfigured so third-party libraries
(SQLAlchemy, httpx, uvicorn) emit through the same pipeline.
"""
from __future__ import annotations

import logging
import logging.config
import sys

import structlog

from app.core.config import settings


def configure_logging() -> None:
    """
    Configure structlog + stdlib logging.

    Call this once, before any loggers are used — typically at the top of
    main.py or at Celery worker startup.
    """
    is_dev = settings.APP_ENV in ("development", "test")
    log_level = settings.LOG_LEVEL.upper()

    # ── Shared processors for both dev and prod ───────────────────────────
    shared_processors: list = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    if is_dev:
        renderer = structlog.dev.ConsoleRenderer(colors=True)
    else:
        renderer = structlog.processors.JSONRenderer()

    structlog.configure(
        processors=shared_processors + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processor=renderer,
        foreign_pre_chain=shared_processors,
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    # ── Root logger ───────────────────────────────────────────────────────
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(log_level)

    # ── Silence noisy third-party loggers ─────────────────────────────────
    for noisy in (
        "uvicorn.access",
        "sqlalchemy.engine",
        "neo4j",
        "httpx",
        "certstream",
    ):
        logging.getLogger(noisy).setLevel(
            logging.WARNING if not is_dev else logging.INFO
        )

    logging.getLogger("uvicorn.error").setLevel(logging.ERROR)
