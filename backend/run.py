"""
run.py — Uvicorn entrypoint for local development.

Usage
-----
    python backend/run.py              # dev hot-reload
    python backend/run.py --prod       # production-style (no reload, 4 workers)

In production the container CMD calls uvicorn directly:
    uvicorn app.main:app --host 0.0.0.0 --port 8001 --workers 4
"""
from __future__ import annotations

import argparse
import uvicorn

from app.core.config import settings


def main() -> None:
    parser = argparse.ArgumentParser(description="APK Fraud Intelligence Platform API")
    parser.add_argument("--prod", action="store_true", help="Run in production mode")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()

    if args.prod:
        uvicorn.run(
            "app.main:app",
            host=args.host,
            port=args.port,
            workers=4,
            log_level=settings.LOG_LEVEL.lower(),
            access_log=False,   # handled by RequestLoggingMiddleware
        )
    else:
        uvicorn.run(
            "app.main:app",
            host=args.host,
            port=args.port,
            reload=True,
            log_level="debug",
            access_log=False,
        )


if __name__ == "__main__":
    main()
