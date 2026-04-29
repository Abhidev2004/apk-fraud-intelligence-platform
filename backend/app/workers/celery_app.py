"""
celery_app.py — Celery application instance with three prioritised queues.

Queue design
------------
  analysis   — CPU-heavy static analysis (MobSF, Androguard, YARA).
               concurrency=2 to avoid OOM on APK parsing.
  enrichment — Network I/O tasks (URLScan, AbuseIPDB, PhishTank).
               concurrency=4; these are mostly async-wait on HTTP responses.
  clustering — HDBSCAN / TLSH batch job. concurrency=1 so it never
               races with itself and gets a clean DB snapshot.

Per-queue time limits are enforced by the task decorators in tasks.py;
the global hard_time_limit here is a last-resort safety net.

Result expiry
-------------
24 hours (86 400 s). Celery stores task state and return values in Redis.
Older results are evicted automatically.

Beat schedule
-------------
check_certstream_task — every 5 minutes, hits the Redis certstream list.
"""
from __future__ import annotations

from celery import Celery
from celery.schedules import crontab
from kombu import Exchange, Queue

from app.core.config import settings

# ---------------------------------------------------------------------------
# Exchanges and queues
# ---------------------------------------------------------------------------

default_exchange = Exchange("default", type="direct")

QUEUES = (
    Queue("analysis",   default_exchange, routing_key="analysis"),
    Queue("enrichment", default_exchange, routing_key="enrichment"),
    Queue("clustering", default_exchange, routing_key="clustering"),
)

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

celery_app = Celery(
    "apkfraud",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    # ── Serialisation ──────────────────────────────────────────────────────
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],

    # ── Timezone ───────────────────────────────────────────────────────────
    timezone="UTC",
    enable_utc=True,

    # ── Result TTL ─────────────────────────────────────────────────────────
    result_expires=86_400,           # 24 hours

    # ── Queues ─────────────────────────────────────────────────────────────
    task_queues=QUEUES,
    task_default_queue="analysis",
    task_default_exchange="default",
    task_default_routing_key="analysis",

    # ── Routing table: task name → queue ───────────────────────────────────
    task_routes={
        "tasks.analyze_apk_task":       {"queue": "analysis"},
        "tasks.enrich_domain_task":     {"queue": "enrichment"},
        "tasks.cluster_campaign_task":  {"queue": "clustering"},
        "tasks.check_certstream_task":  {"queue": "enrichment"},
    },

    # ── Per-queue worker concurrency is set at launch via CLI:
    #    celery -A app.workers.celery_app worker -Q analysis   -c 2
    #    celery -A app.workers.celery_app worker -Q enrichment -c 4
    #    celery -A app.workers.celery_app worker -Q clustering -c 1

    # ── Visibility & reliability ────────────────────────────────────────────
    task_track_started=True,
    task_acks_late=True,             # ack only after task completes (safer)
    worker_prefetch_multiplier=1,    # one task at a time per worker slot
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,  # suppress Celery 6.0 warning

    # ── Global hard time limit (tasks set their own soft limits) ───────────
    task_time_limit=700,             # absolute ceiling across all queues
    task_soft_time_limit=650,        # gives tasks 50 s to clean up

    # ── Beat schedule ───────────────────────────────────────────────────────
    beat_schedule={
        "check-certstream-every-5-min": {
            "task": "tasks.check_certstream_task",
            "schedule": 300,         # every 300 seconds
            "options": {"queue": "enrichment"},
        },
        "nightly-recluster": {
            "task": "tasks.cluster_campaign_task",
            "schedule": crontab(hour=2, minute=0),   # 02:00 UTC daily
            "options": {"queue": "clustering"},
        },
    },
)
