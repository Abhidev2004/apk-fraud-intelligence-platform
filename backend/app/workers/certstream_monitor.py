"""
certstream_monitor.py — Real-time Certificate Transparency log monitor.

Runs as a standalone long-lived process (NOT a Celery task) that subscribes
to the CertStream WebSocket feed and pushes suspicious domains to a Redis
list, which check_certstream_task drains every 5 minutes.

Launch
------
    python -m app.workers.certstream_monitor

Or via the Dockerfile / docker-compose service command::

    command: python -m app.workers.certstream_monitor

Architecture
------------
                    CertStream WS (wss://certstream.calidog.io/)
                            │  (new CT log entries)
                            ▼
               certstream_monitor.py  ←─ runs forever
                   keyword match?
                            │  yes
                            ▼
               LPUSH  certstream:suspicious_domains  (Redis list)
                            │
                    (every 5 min)
                            ▼
               check_certstream_task  (Celery Beat)
                   LRANGE / LTRIM → create Alerts in DB

Keyword matching
----------------
Domains are flagged when the certificate CN or SAN entries contain any of
the keywords defined in settings.CERTSTREAM_KEYWORDS (comma-separated env var).
Default: "banking,wallet,payment,upi,paytm,gpay,phonepe,bhim"
"""
from __future__ import annotations

import json
import logging
import signal
import sys
import time
from datetime import datetime, timezone
from typing import Any

import certstream
import redis as redis_lib

from app.core.config import settings

logging.basicConfig(
    level=settings.LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("certstream_monitor")

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

_REDIS_LIST = "certstream:suspicious_domains"
_MAX_LIST_SIZE = 10_000   # safety cap — prevents unbounded Redis memory growth

_KEYWORDS: list[str] = [
    kw.strip().lower()
    for kw in getattr(settings, "CERTSTREAM_KEYWORDS", "banking,wallet,payment,upi,paytm,gpay,phonepe,bhim").split(",")
    if kw.strip()
]

logger.info("Monitoring for keywords: %s", _KEYWORDS)

# ---------------------------------------------------------------------------
# Redis client (module-level, reconnects automatically)
# ---------------------------------------------------------------------------

def _redis() -> redis_lib.Redis:
    return redis_lib.from_url(settings.REDIS_URL, decode_responses=True, socket_keepalive=True)


# ---------------------------------------------------------------------------
# Callback
# ---------------------------------------------------------------------------

def _is_suspicious(leaf_cert: dict[str, Any]) -> tuple[bool, str]:
    """
    Return (True, matched_keyword) if any SAN or CN contains a suspicious keyword.
    """
    subject_cn: str = (leaf_cert.get("subject", {}).get("CN") or "").lower()
    sans: list[str] = [
        s.lower()
        for s in leaf_cert.get("extensions", {}).get("subjectAltName", "").split(", ")
        if s
    ]

    candidates = [subject_cn] + sans
    for field in candidates:
        for kw in _KEYWORDS:
            if kw in field:
                return True, kw
    return False, ""


def callback(message: dict[str, Any], context: dict) -> None:
    """
    Called by certstream for every new certificate batch.

    Filters 'heartbeat' messages, then checks each certificate's CN / SANs
    against the keyword list.  Suspicious ones are pushed to Redis.
    """
    if message.get("message_type") == "heartbeat":
        return

    try:
        leaf = message["data"]["leaf_cert"]
        suspicious, keyword = _is_suspicious(leaf)
        if not suspicious:
            return

        # Extract domain from CN
        cn = leaf.get("subject", {}).get("CN", "unknown")
        domain = cn.lstrip("*.").lower()

        payload = json.dumps({
            "domain":  domain,
            "cn":      cn,
            "keyword": keyword,
            "ts":      datetime.now(timezone.utc).isoformat(),
        })

        r = context["redis"]

        # Enforce cap — drop oldest if list is too long
        current_len = r.llen(_REDIS_LIST)
        if current_len >= _MAX_LIST_SIZE:
            r.ltrim(_REDIS_LIST, 1, -1)   # drop oldest

        r.lpush(_REDIS_LIST, payload)
        logger.info("Flagged: %s (keyword=%s)", domain, keyword)

    except (KeyError, TypeError) as exc:
        logger.debug("Malformed certstream message: %s", exc)
    except redis_lib.RedisError as exc:
        logger.error("Redis push failed: %s", exc)
        # Reconnect on next callback
        try:
            context["redis"] = _redis()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Entry-point
# ---------------------------------------------------------------------------

def _handle_sigterm(signum, frame) -> None:  # noqa: ANN001
    logger.info("SIGTERM received — shutting down certstream monitor.")
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_sigterm)

    r = _redis()
    context = {"redis": r}

    ws_url = getattr(settings, "CERTSTREAM_WS_URL", "wss://certstream.calidog.io/")
    logger.info("Connecting to CertStream at %s …", ws_url)

    from certstream.core import CertStreamClient

    def patched_on_open(self, *args):
        import logging
        logging.getLogger('certstream').info("Connection established to CertStream! Listening for events...")
        if self.on_open_handler:
            self.on_open_handler()

    def patched_on_error(self, *args):
        import logging
        ex = args[-1] if args else None
        if type(ex) == KeyboardInterrupt:
            raise
        if self.on_error_handler:
            self.on_error_handler(ex)
        logging.getLogger('certstream').error("Error connecting to CertStream - {} - Sleeping for a few seconds and trying again...".format(ex))

    CertStreamClient._on_open = patched_on_open
    CertStreamClient._on_error = patched_on_error

    while True:
        try:
            certstream.listen_for_events(
                callback,
                url=ws_url,
                context=context,
            )
        except KeyboardInterrupt:
            logger.info("Keyboard interrupt — stopping.")
            break
        except Exception as exc:
            logger.error("CertStream connection dropped: %s — reconnecting in 10 s.", exc)
            time.sleep(10)


if __name__ == "__main__":
    main()
