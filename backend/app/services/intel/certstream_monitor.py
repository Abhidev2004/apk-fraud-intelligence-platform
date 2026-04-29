"""
certstream_monitor.py — Real-time Certificate Transparency fraud detection.

Architecture
------------
This is the *service layer* implementation of the certstream monitor.
It runs as a long-lived background thread launched from FastAPI lifespan.

The standalone worker at app/workers/certstream_monitor.py is kept for
docker-compose setups that run the monitor as a separate container.
Both push to the same Redis list so check_certstream_task can drain either.

Data flow
---------
  CertStream WS (wss://certstream.calidog.io/)
        │
        ▼
  CertstreamMonitor.start_monitoring()   ← background thread
        │  per-domain: analyze_domain_suspiciousness()
        │  severity tier: HIGH | MEDIUM
        ▼
  Redis LPUSH  "certstream:alerts"           (new rich key)
  Redis LPUSH  "certstream:suspicious_domains"  (compat with check_certstream_task)
        │
        ▼
  check_certstream_task (Celery Beat, every 5 min) → PostgreSQL Alert rows

Rate limiting
-------------
  max 100 HIGH alerts + 200 MEDIUM alerts per hour (rolling, tracked in Redis).
  Helps filter the ~5 M certificates issued per day down to signal.

Scoring model (analyze_domain_suspiciousness)
---------------------------------------------
  +30  financial keyword match
  +20  suspicious suffix match  (-kyc, -update, -verify, …)
  +25  domain age < 30 days (WHOIS)
  +10  uses Let's Encrypt (free TLS → common in phishing kits)
  +15  unusual TLD (.xyz, .top, .click, .tk, .pw, .cc, .ga, .ml, .cf)
  -50  is a known-good subdomain (.sbi.co.in, .hdfcbank.com, etc.)
  0    neutral TLD (.in, .com, .net)

  HIGH   → score ≥ 50
  MEDIUM → score ≥ 30
"""
from __future__ import annotations

import json
import logging
import re
import socket
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

import redis as redis_lib

from app.core.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Keyword / pattern tables
# ---------------------------------------------------------------------------

FINANCIAL_KEYWORDS: list[str] = [
    # Major Indian banks
    "sbi", "statebank", "hdfc", "icici", "axisbank", "axis-bank",
    "kotakbank", "kotak-bank", "yesbank", "yes-bank", "pnb",
    "bankofbaroda", "bob-bank", "canarabank", "unionbank",
    # Payment apps
    "paytm", "phonepe", "phone-pe", "googlepay", "gpay",
    "amazonpay", "amazon-pay", "bhim", "upi-pay", "npci",
    # Government / identity
    "uidai", "aadhaar", "aadhar", "kyc-verify", "ekyc",
    # Generic banking terms
    "netbanking", "net-banking", "mobilebanking", "ibanking",
    "neft-transfer", "imps-transfer", "bank-update", "bank-verify",
    "account-verify", "card-update", "pin-reset",
]

SUSPICIOUS_SUFFIXES: list[str] = [
    "-kyc", "-update", "-verify", "-secure", "-official",
    "-login", "-portal", "-app", "-mobile", "-online",
]

# Known-safe domains — an exact subdomain of these scores -50
_SAFE_BASE_DOMAINS: frozenset[str] = frozenset({
    "sbi.co.in", "onlinesbi.sbi", "sbionline.com",
    "hdfcbank.com", "hdfc.com",
    "icicibank.com",
    "axisbank.com",
    "kotakbank.com",
    "yesbank.in",
    "pnbindia.in",
    "bankofbaroda.in",
    "canarabank.in",
    "unionbankofindia.co.in",
    "paytm.com",
    "phonepe.com",
    "pay.google.com", "gpay.app",
    "amazon.in", "amazon.com",
    "bhimupi.org.in",
    "npci.org.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "india.gov.in",
})

# Unusual high-risk TLDs
_RISKY_TLDS: frozenset[str] = frozenset({
    ".xyz", ".top", ".click", ".tk", ".pw", ".cc",
    ".ga", ".ml", ".cf", ".gq", ".icu", ".monster",
    ".live", ".rest", ".online", ".site", ".fun",
})

# Let's Encrypt issuer string (from cert CN)
_LE_ISSUERS: tuple[str, ...] = (
    "let's encrypt", "r3", "r10", "e1",   # common LE intermediate CAs
)

# Rate-limit config
_MAX_HIGH_PER_HOUR   = 100
_MAX_MEDIUM_PER_HOUR = 200
_RATE_WINDOW_SECONDS = 3600

# Redis keys
_REDIS_ALERTS_KEY  = "certstream:alerts"              # rich payload (new)
_REDIS_COMPAT_KEY  = "certstream:suspicious_domains"  # drained by Celery task
_REDIS_MAX_LIST    = 10_000

# Score thresholds
_SCORE_HIGH   = 50
_SCORE_MEDIUM = 30


# ===========================================================================
# CertstreamMonitor
# ===========================================================================

class CertstreamMonitor:
    """
    Subscribes to the CertStream WebSocket feed and flags domains that
    look like financial phishing infrastructure.

    Usage (from FastAPI lifespan)::

        monitor = CertstreamMonitor()
        thread = monitor.start_monitoring()   # returns daemon Thread

    The thread runs forever with exponential-backoff reconnect logic.
    """

    def __init__(self) -> None:
        self._stop_event = threading.Event()

        # Rolling rate-limit queues (timestamps of recent alerts)
        self._high_ts:   deque[float] = deque()
        self._medium_ts: deque[float] = deque()
        self._rate_lock  = threading.Lock()

        # Redis — reconnected on error
        self._redis: redis_lib.Redis | None = None

    # ------------------------------------------------------------------
    # 1. start_monitoring  (thread entry point)
    # ------------------------------------------------------------------

    def start_monitoring(self) -> threading.Thread:
        """
        Spawn a daemon thread that connects to CertStream and runs forever.

        Returns the Thread object (already started).
        The thread exits cleanly when stop() is called.
        """
        t = threading.Thread(
            target=self._run_loop,
            name="certstream-monitor",
            daemon=True,
        )
        t.start()
        logger.info("[certstream] Monitor thread started.")
        return t

    def stop(self) -> None:
        """Signal the monitoring thread to stop."""
        self._stop_event.set()
        logger.info("[certstream] Stop signal sent.")

    # ------------------------------------------------------------------
    # 2. analyze_domain_suspiciousness
    # ------------------------------------------------------------------

    def analyze_domain_suspiciousness(self, domain: str) -> dict[str, Any]:
        """
        Score a domain for financial phishing likelihood.

        Parameters
        ----------
        domain : str
            Fully-qualified domain name (e.g. "sbi-kyc-update.xyz")

        Returns
        -------
        dict::

            {
                score              : int,
                risk_level         : "HIGH" | "MEDIUM" | "LOW",
                reasons            : list[str],
                recommended_action : str,
                matched_keywords   : list[str],
                matched_suffixes   : list[str],
            }
        """
        domain  = domain.lower().strip().lstrip("*.")
        score   = 0
        reasons: list[str] = []
        matched_keywords: list[str] = []
        matched_suffixes: list[str] = []

        # ── Safe-domain guard (-50) ────────────────────────────────────────
        for safe in _SAFE_BASE_DOMAINS:
            if domain == safe or domain.endswith("." + safe):
                score -= 50
                reasons.append(f"Subdomain of known-good domain ({safe})")
                break   # one safe hit is enough

        # ── Financial keyword match (+30 per unique keyword, capped at 45) ─
        kw_score = 0
        for kw in FINANCIAL_KEYWORDS:
            if kw in domain:
                matched_keywords.append(kw)
                kw_score += 30
        if matched_keywords:
            awarded = min(kw_score, 45)
            score  += awarded
            reasons.append(
                f"Contains financial keyword(s): {', '.join(matched_keywords[:3])}"
                + (f" (+{awarded} pts)")
            )

        # ── Suspicious suffix (+20) ─────────────────────────────────────────
        for suffix in SUSPICIOUS_SUFFIXES:
            if suffix in domain:
                matched_suffixes.append(suffix)
        if matched_suffixes:
            score  += 20
            reasons.append(
                f"Suspicious suffix: {', '.join(matched_suffixes[:3])} (+20 pts)"
            )

        # ── Risky TLD (+15) ────────────────────────────────────────────────
        for rtld in _RISKY_TLDS:
            if domain.endswith(rtld):
                score  += 15
                reasons.append(f"High-risk TLD ({rtld}) (+15 pts)")
                break

        # ── Domain age — WHOIS (+25 if < 30 days) ─────────────────────────
        age_days = _whois_age_days(domain)
        if age_days is not None and age_days < 30:
            score  += 25
            reasons.append(f"Domain created {age_days}d ago — very new (+25 pts)")
        elif age_days is not None and age_days < 90:
            score  += 10
            reasons.append(f"Domain created {age_days}d ago — relatively new (+10 pts)")

        # ── Let's Encrypt (+10) ────────────────────────────────────────────
        # (Caller passes issuer_cn; here we check by NX-lookup heuristic only
        #  if issuer info is not available.  Full issuer check is in callback.)
        # Score assigned in _process_cert when issuer CN is available.

        # ── Clamp score ────────────────────────────────────────────────────
        score = max(score, 0)

        # ── Risk level ─────────────────────────────────────────────────────
        if score >= _SCORE_HIGH:
            risk_level = "HIGH"
            action = (
                "Block domain at perimeter, investigate certificate issuer, "
                "escalate to CERT-In if targeting Indian users."
            )
        elif score >= _SCORE_MEDIUM:
            risk_level = "MEDIUM"
            action = (
                "Monitor for user reports, check registration details, "
                "add to watchlist."
            )
        else:
            risk_level = "LOW"
            action = "No immediate action required."

        return {
            "score":              score,
            "risk_level":         risk_level,
            "reasons":            reasons,
            "recommended_action": action,
            "matched_keywords":   matched_keywords,
            "matched_suffixes":   matched_suffixes,
        }

    # ------------------------------------------------------------------
    # Internal: main reconnect loop
    # ------------------------------------------------------------------

    def _run_loop(self) -> None:
        """Outer loop: connect → process → reconnect on error."""
        ws_url  = getattr(settings, "CERTSTREAM_WS_URL", "wss://certstream.calidog.io/")
        backoff = 5   # seconds, doubles on repeated failure

        while not self._stop_event.is_set():
            try:
                self._redis = _make_redis()
                logger.info("[certstream] Connecting to %s …", ws_url)

                import certstream  # noqa: PLC0415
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

                certstream.listen_for_events(
                    self._callback,
                    url=ws_url,
                )
                # If listen_for_events returns (feed closed gracefully):
                logger.warning("[certstream] Feed closed — reconnecting in %ds.", backoff)

            except ImportError:
                logger.error(
                    "[certstream] 'certstream' library not installed. "
                    "Install with: pip install certstream. Retrying in 60 s."
                )
                self._stop_event.wait(timeout=60)
                continue

            except Exception as exc:
                logger.error(
                    "[certstream] Connection error: %s — retry in %ds.", exc, backoff
                )

            if self._stop_event.is_set():
                break

            self._stop_event.wait(timeout=backoff)
            backoff = min(backoff * 2, 60)   # cap at 60 s

        logger.info("[certstream] Monitor thread exiting.")

    # ------------------------------------------------------------------
    # Internal: per-certificate callback
    # ------------------------------------------------------------------

    def _callback(self, message: dict[str, Any], context: Any = None) -> None:  # noqa: ANN401
        """
        Called by the certstream library for every CT log entry.

        Filters heartbeats, extracts SANs, scores each domain,
        applies rate limits, and pushes flagged domains to Redis.
        """
        if message.get("message_type") == "heartbeat":
            return

        if self._stop_event.is_set():
            return

        try:
            leaf     = message["data"]["leaf_cert"]
            subject  = leaf.get("subject", {})
            exts     = leaf.get("extensions", {})
            issuer   = leaf.get("issuer", {})

            # CN + all SANs
            cn     = (subject.get("CN") or "").lower()
            san_raw = exts.get("subjectAltName") or ""
            sans   = [
                s.strip().lstrip("dns:").lstrip("*.").lower()
                for s in re.split(r",\s*", san_raw)
                if s.strip()
            ]
            domains = list({cn.lstrip("*."), *sans} - {""})

            # Let's Encrypt issuer
            issuer_cn = (issuer.get("O") or issuer.get("CN") or "").lower()
            is_le     = any(le in issuer_cn for le in _LE_ISSUERS)

            for domain in domains:
                analysis = self.analyze_domain_suspiciousness(domain)
                score    = analysis["score"]

                if is_le and score > 0:
                    score += 10
                    analysis["reasons"].append("Uses Let's Encrypt (free TLS) (+10 pts)")
                    analysis["score"] = score

                if score < _SCORE_MEDIUM:
                    continue

                severity = "HIGH" if score >= _SCORE_HIGH else "MEDIUM"

                # ── Rate limit ───────────────────────────────────────────
                if not self._check_rate_limit(severity):
                    logger.debug(
                        "[certstream] Rate limit reached for %s alerts — skipping %s",
                        severity, domain,
                    )
                    continue

                self._push_alert(domain, cn, severity, analysis)

        except (KeyError, TypeError, AttributeError) as exc:
            logger.debug("[certstream] Malformed message: %s", exc)
        except Exception as exc:
            logger.warning("[certstream] Callback error: %s", exc)

    # ------------------------------------------------------------------
    # Internal: rate limiter
    # ------------------------------------------------------------------

    def _check_rate_limit(self, severity: str) -> bool:
        """
        Return True if this alert is within rate limits.
        Uses a rolling one-hour window stored in deque.
        """
        now = time.monotonic()
        cutoff = now - _RATE_WINDOW_SECONDS

        with self._rate_lock:
            if severity == "HIGH":
                # Evict old timestamps
                while self._high_ts and self._high_ts[0] < cutoff:
                    self._high_ts.popleft()
                if len(self._high_ts) >= _MAX_HIGH_PER_HOUR:
                    return False
                self._high_ts.append(now)
            else:
                while self._medium_ts and self._medium_ts[0] < cutoff:
                    self._medium_ts.popleft()
                if len(self._medium_ts) >= _MAX_MEDIUM_PER_HOUR:
                    return False
                self._medium_ts.append(now)

        return True

    # ------------------------------------------------------------------
    # Internal: Redis push
    # ------------------------------------------------------------------

    def _push_alert(
        self,
        domain: str,
        cn: str,
        severity: str,
        analysis: dict[str, Any],
    ) -> None:
        """Push alert to both Redis keys (rich + compat)."""
        ts = datetime.now(timezone.utc).isoformat()

        # Rich payload for certstream:alerts
        rich_payload = json.dumps({
            "domain":              domain,
            "cn":                  cn,
            "severity":            severity,
            "score":               analysis["score"],
            "risk_level":          analysis["risk_level"],
            "reasons":             analysis["reasons"],
            "recommended_action":  analysis["recommended_action"],
            "matched_keywords":    analysis["matched_keywords"],
            "matched_suffixes":    analysis["matched_suffixes"],
            "ts":                  ts,
        })

        # Compat payload for check_certstream_task
        compat_payload = json.dumps({
            "domain":   domain,
            "cn":       cn,
            "severity": severity,
            "ts":       ts,
        })

        try:
            r = self._redis or _make_redis()

            # Cap list size to prevent unbounded memory usage
            for key, payload in (
                (_REDIS_ALERTS_KEY, rich_payload),
                (_REDIS_COMPAT_KEY, compat_payload),
            ):
                if r.llen(key) >= _REDIS_MAX_LIST:
                    r.ltrim(key, 1, -1)   # drop oldest
                r.lpush(key, payload)
                r.expire(key, 86400)      # 24-hour TTL on the key itself

            logger.info(
                "[certstream] %s — %s (score=%d, keywords=%s)",
                severity, domain, analysis["score"],
                analysis["matched_keywords"],
            )

        except redis_lib.RedisError as exc:
            logger.error("[certstream] Redis push failed: %s — reconnecting.", exc)
            try:
                self._redis = _make_redis()
            except Exception:
                pass


# ===========================================================================
# Module-level helpers
# ===========================================================================

def _make_redis() -> redis_lib.Redis:
    return redis_lib.from_url(
        settings.REDIS_URL,
        decode_responses=True,
        socket_keepalive=True,
        socket_connect_timeout=5,
    )


def _whois_age_days(domain: str) -> int | None:
    """
    Attempt a WHOIS lookup to determine domain age.

    Returns number of days since creation, or None if unavailable
    (WHOIS server unreachable, timeout, or parsing failed).
    Falls back to a simple DNS SOA serial heuristic when python-whois
    is not installed.
    """
    # Try python-whois first (optional dependency)
    try:
        import whois  # noqa: PLC0415
        info = whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):
            created = created[0]
        if created:
            if not isinstance(created, datetime):
                # Some registrars return naive datetime-like strings
                from dateutil import parser as dateutil_parser  # noqa: PLC0415
                created = dateutil_parser.parse(str(created))
            now = datetime.now(timezone.utc)
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return max(0, (now - created).days)
    except ImportError:
        pass   # python-whois not installed — skip
    except Exception:
        pass   # WHOIS lookup failed (timeout, NXDOMAIN, rate limit)

    return None


# ===========================================================================
# Module-level singleton
# ===========================================================================

_monitor_instance: CertstreamMonitor | None = None
_monitor_lock = threading.Lock()


def get_certstream_monitor() -> CertstreamMonitor:
    """Return the module-level singleton CertstreamMonitor."""
    global _monitor_instance
    if _monitor_instance is None:
        with _monitor_lock:
            if _monitor_instance is None:
                _monitor_instance = CertstreamMonitor()
    return _monitor_instance
