"""
tasks.py — Celery task definitions for APK analysis pipeline.

Queue routing:
  analysis   → analyze_apk_task
  enrichment → enrich_domain_task, check_certstream_task
  clustering → cluster_campaign_task
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import os
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
import redis as redis_lib
from celery import Task, states
from celery.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger
from minio import Minio
from sqlalchemy import select, update

from app.workers.celery_app import celery_app
from app.core.config import settings

logger = get_task_logger(__name__)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _redis() -> redis_lib.Redis:
    return redis_lib.from_url(settings.REDIS_URL, decode_responses=True)


def _minio() -> Minio:
    return Minio(
        settings.MINIO_ENDPOINT,
        access_key=settings.MINIO_ACCESS_KEY,
        secret_key=settings.MINIO_SECRET_KEY,
        secure=settings.MINIO_USE_SSL,
    )


def _set_progress(apk_id: str, pct: int, stage: str) -> None:
    """Store progress in Redis as JSON. TTL = 24 h."""
    r = _redis()
    r.setex(
        f"progress:{apk_id}",
        86_400,
        json.dumps({"pct": pct, "stage": stage, "ts": time.time()}),
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@contextlib.contextmanager
def _tmp_apk(data: bytes):
    """Write bytes to a NamedTemporaryFile, yield path, auto-delete."""
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
        f.write(data)
        tmp_path = f.name
    try:
        yield tmp_path
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)


def _sync_db_session():
    """Return a synchronous psycopg2-backed SQLAlchemy session for Celery workers.

    Celery workers run in a plain synchronous thread pool, so we can't use
    the asyncpg engine.  We derive a sync URL from DATABASE_URL by swapping
    the dialect.
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    sync_url = settings.DATABASE_URL.replace(
        "postgresql+asyncpg://", "postgresql+psycopg2://"
    )
    engine = create_engine(sync_url, pool_pre_ping=True, pool_recycle=1800)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    return Session()


# ===========================================================================
# Task 1 — analyze_apk_task
# ===========================================================================

@celery_app.task(
    name="tasks.analyze_apk_task",
    bind=True,
    queue="analysis",
    max_retries=3,
    default_retry_delay=60,
    soft_time_limit=570,
    time_limit=600,
    acks_late=True,
)
def analyze_apk_task(self: Task, apk_id: str, minio_path: str) -> dict[str, Any]:
    """
    Full APK analysis pipeline.

    Progress milestones (stored in Redis "progress:{apk_id}"):
      10% download  →  20% mobsf  →  40% androguard  →  55% apkleaks
      65% apkid     →  75% yara   →  85% phash/brand →  90% enqueue enrichment
      95% neo4j     →  98% risk score  →  100% complete
    """
    from app.models.apk_sample import APKSample
    from app.models.alert import Alert
    from app.models.certificate import Certificate, APKCertificate
    from app.models.url import ExtractedURL
    from app.models.risk_factor import RiskFactor

    db = _sync_db_session()

    try:
        # ── Mark as analyzing ────────────────────────────────────────────────
        db.execute(
            update(APKSample)
            .where(APKSample.id == uuid.UUID(apk_id))
            .values(analysis_status="analyzing")
        )
        db.commit()
        self.update_state(state=states.STARTED, meta={"pct": 5, "stage": "starting"})

        # ── 10% Download from MinIO ──────────────────────────────────────────
        _set_progress(apk_id, 10, "download")
        self.update_state(state="PROGRESS", meta={"pct": 10, "stage": "download"})
        bucket, obj_key = minio_path.split("/", 1)
        mc = _minio()
        response = mc.get_object(bucket, obj_key)
        apk_bytes = response.read()
        response.close()

        with _tmp_apk(apk_bytes) as tmp_path:

            # ── 20% MobSF ───────────────────────────────────────────────────
            _set_progress(apk_id, 20, "mobsf")
            self.update_state(state="PROGRESS", meta={"pct": 20, "stage": "mobsf"})
            mobsf_result = _run_mobsf(tmp_path, apk_bytes)

            # ── 40% Deep analysis (Androguard + APKLeaks + APKiD) ──────────
            _set_progress(apk_id, 40, "androguard")
            self.update_state(state="PROGRESS", meta={"pct": 40, "stage": "androguard"})
            deep = _run_deep_analysis(tmp_path, apk_id)
            andro_result  = deep["andro_result"]   # compat alias
            apkid_result  = deep["apkid_result"]   # compat alias

            # ── 55% APKLeaks (already done inside deep analysis) ─────────────
            _set_progress(apk_id, 55, "apkleaks")
            self.update_state(state="PROGRESS", meta={"pct": 55, "stage": "apkleaks"})
            leaked_urls = deep["leaked_urls"]       # list[{url,domain,url_type}]

            # ── 65% APKiD (already done inside deep analysis) ────────────────
            _set_progress(apk_id, 65, "apkid")
            self.update_state(state="PROGRESS", meta={"pct": 65, "stage": "apkid"})

            # ── 75% YARA ────────────────────────────────────────────────────
            _set_progress(apk_id, 75, "yara")
            self.update_state(state="PROGRESS", meta={"pct": 75, "stage": "yara"})
            yara_matches = _run_yara(tmp_path)

            # ── 85% icon pHash + brand check ────────────────────────────────
            _set_progress(apk_id, 85, "brand_check")
            self.update_state(state="PROGRESS", meta={"pct": 85, "stage": "brand_check"})
            brand_result = _run_phash_brand_check(
                tmp_path, db,
                precomputed_phash=deep.get("deep", {}).get("icon_phash"),
            )

        # ── 90% Enqueue enrichment for extracted URLs ────────────────────────
        _set_progress(apk_id, 90, "enqueue_enrichment")
        all_urls = leaked_urls + (mobsf_result.get("urls") or [])
        domains_seen: set[str] = set()
        url_rows: list[ExtractedURL] = []

        for url_info in all_urls:
            domain = url_info.get("domain", "")
            url_text = url_info.get("url", "")
            if not url_text:
                continue
            url_row = ExtractedURL(
                apk_id=uuid.UUID(apk_id),
                url=url_text,
                domain=domain or None,
                url_type=url_info.get("url_type", "unknown"),
            )
            url_rows.append(url_row)
            if domain and domain not in domains_seen:
                domains_seen.add(domain)
                enrich_domain_task.apply_async(
                    args=[domain, apk_id],
                    queue="enrichment",
                )
        if url_rows:
            db.add_all(url_rows)
            db.commit()

        # ── 95% Neo4j nodes / edges ──────────────────────────────────────────
        _set_progress(apk_id, 95, "neo4j")
        self.update_state(state="PROGRESS", meta={"pct": 95, "stage": "neo4j"})
        _write_neo4j_nodes(apk_id, andro_result, mobsf_result)

        # ── 98% Risk score ───────────────────────────────────────────────────
        _set_progress(apk_id, 98, "risk_scoring")
        self.update_state(state="PROGRESS", meta={"pct": 98, "stage": "risk_scoring"})
        risk_score, risk_level, risk_factors = _calculate_risk(
            andro_result, mobsf_result, yara_matches, apkid_result, brand_result
        )

        # Persist risk factors
        rf_rows = [
            RiskFactor(
                apk_id=uuid.UUID(apk_id),
                factor_type=rf["factor_type"],
                description=rf.get("description"),
                score_contribution=rf["score_contribution"],
                evidence=rf.get("evidence"),
            )
            for rf in risk_factors
        ]
        if rf_rows:
            db.add_all(rf_rows)

        # ── 100% Finalise DB record ──────────────────────────────────────────
        update_vals: dict[str, Any] = {
            "analysis_status": "complete",
            "risk_score": risk_score,
            "risk_level": risk_level,
        }
        # Merge androguard metadata
        if andro_result:
            update_vals.update({
                "sha1":         andro_result.get("sha1"),
                "md5":          andro_result.get("md5"),
                "package_name": andro_result.get("package_name"),
                "app_name":     andro_result.get("app_name"),
                "version_name": andro_result.get("version_name"),
                "version_code": andro_result.get("version_code"),
            })
        db.execute(
            update(APKSample)
            .where(APKSample.id == uuid.UUID(apk_id))
            .values(**update_vals)
        )

        # Auto-alert for HIGH / CRITICAL risk
        if risk_level in ("HIGH", "CRITICAL"):
            alert = Alert(
                alert_type="high_risk_apk",
                severity="HIGH" if risk_level == "HIGH" else "CRITICAL",
                title=f"{'HIGH' if risk_level == 'HIGH' else 'CRITICAL'} risk APK detected",
                description=(
                    f"APK {apk_id[:8]}… scored {risk_score:.1f}/100 ({risk_level}). "
                    f"Top factor: {risk_factors[0]['factor_type'] if risk_factors else 'unknown'}."
                ),
                related_apk_id=uuid.UUID(apk_id),
            )
            db.add(alert)

        db.commit()
        _set_progress(apk_id, 100, "complete")

        return {
            "apk_id": apk_id,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "status": "complete",
        }

    except SoftTimeLimitExceeded:
        db.execute(
            update(APKSample)
            .where(APKSample.id == uuid.UUID(apk_id))
            .values(analysis_status="failed")
        )
        db.commit()
        _set_progress(apk_id, 0, "timeout")
        raise

    except Exception as exc:
        logger.exception("analyze_apk_task failed for %s: %s", apk_id, exc)
        db.execute(
            update(APKSample)
            .where(APKSample.id == uuid.UUID(apk_id))
            .values(analysis_status="failed")
        )
        db.commit()
        _set_progress(apk_id, 0, "failed")
        raise self.retry(exc=exc, countdown=60 * (self.request.retries + 1))

    finally:
        db.close()


# ---------------------------------------------------------------------------
# Analysis sub-routines (called inside analyze_apk_task)
# ---------------------------------------------------------------------------

def _run_mobsf(tmp_path: str, apk_bytes: bytes) -> dict[str, Any]:
    """
    Submit APK to MobSF via MobSFService, parse findings, return a rich dict.

    Celery workers are synchronous; we use asyncio.run() to drive the async
    service.  Falls back gracefully (returns {}) when MobSF is unavailable.
    """
    if not settings.MOBSF_API_KEY:
        logger.info("MOBSF_API_KEY not set — skipping MobSF analysis.")
        return {}

    import asyncio  # noqa: PLC0415
    from app.services.analysis.mobsf_service import (  # noqa: PLC0415
        MobSFService,
        MobSFError,
    )

    svc = MobSFService()

    async def _analyse() -> dict[str, Any]:
        filename = os.path.basename(tmp_path)
        mobsf_hash = await svc.upload_apk(apk_bytes, filename)
        report = await svc.start_scan(mobsf_hash)
        findings = svc.extract_key_findings(report)

        # Normalise URLs for the enrichment pipeline
        raw_urls = (
            report.get("urls", {}).get("URLs", [])
            if isinstance(report.get("urls"), dict)
            else report.get("urls", [])
        )
        urls = [
            {
                "url": u,
                "domain": u.split("/")[2] if "://" in u else u,
                "url_type": "api",
            }
            for u in raw_urls
            if isinstance(u, str)
        ]

        return {
            # Legacy keys consumed by _calculate_risk
            "permissions": report.get("permissions", {}),
            "activities":  report.get("activities", []),
            "services":    report.get("services", []),
            "score":       findings.get("security_score") or 0,
            "urls":        urls,
            # Enriched findings from MobSFService.extract_key_findings
            "findings":    findings,
            # Keep raw MobSF hash for potential later scorecard lookups
            "mobsf_hash":  mobsf_hash,
        }

    try:
        return asyncio.run(_analyse())
    except MobSFError as exc:
        logger.warning("MobSF analysis failed (non-fatal): %s", exc)
        return {}
    except Exception as exc:
        logger.warning("MobSF unexpected error (non-fatal): %s", exc)
        return {}


def _run_deep_analysis(tmp_path: str, apk_id: str) -> dict[str, Any]:
    """
    Run Androguard + APKLeaks + APKiD via DeepAnalysisService and return
    a unified dict with compat aliases for downstream consumers.

    Returns
    -------
    dict:
        andro_result  — flat metadata dict (backwards-compat with risk scorer)
        apkid_result  — {compiler, packers, obfuscators, anti_analysis_tricks}
        leaked_urls   — list[{url, domain, url_type}] for enrichment pipeline
        deep          — full DeepAnalysisService result for Neo4j / storage
    """
    from app.services.analysis.deep_analysis_service import (  # noqa: PLC0415
        get_deep_analysis_service,
    )

    svc = get_deep_analysis_service()

    try:
        full = svc.run_full_pipeline(tmp_path, apk_id)
    except Exception as exc:
        logger.warning("DeepAnalysisService.run_full_pipeline failed: %s", exc)
        full = {"summary": {}, "apkleaks": {}, "apkid": {}, "androguard": {}}

    summary      = full.get("summary", {})
    apkleaks_out = full.get("apkleaks", {})
    apkid_out    = full.get("apkid", {})

    # ── Backwards-compat andro_result dict (consumed by _calculate_risk) ──
    andro_result: dict[str, Any] = {
        "package_name":     summary.get("package_name"),
        "app_name":         summary.get("app_name"),
        "version_name":     summary.get("version_name"),
        "version_code":     summary.get("version_code"),
        "sha1":             summary.get("sha1"),
        "md5":              summary.get("md5"),
        "permissions":      summary.get("permissions", []),
        "cert_sha1":        summary.get("cert_sha1"),
        "cert_subject":     summary.get("cert_subject"),
        "cert_self_signed": summary.get("cert_self_signed"),
        # Extra rich fields for Neo4j writer
        "tlsh_hash":        full.get("tlsh_hash"),
        "icon_phash":       full.get("icon_phash"),
        "suspicious_patterns": summary.get("suspicious_patterns", {}),
    }

    # ── Normalise leaked URLs for enrichment pipeline ──────────────────────
    leaked_urls: list[dict[str, Any]] = []
    for url in apkleaks_out.get("urls", []):
        domain = url.split("/")[2] if "://" in url else ""
        leaked_urls.append({"url": url, "domain": domain, "url_type": "unknown"})

    logger.info(
        "[deep_analysis] %s: pkg=%s certs=%d urls=%d apkid_suspicious=%s",
        apk_id[:8],
        andro_result["package_name"] or "?",
        len(full.get("androguard", {}).get("certificate_info", [])),
        len(leaked_urls),
        apkid_out.get("is_suspicious", False),
    )

    return {
        "andro_result": andro_result,
        "apkid_result": apkid_out,
        "leaked_urls":  leaked_urls,
        "deep":         full,
    }


def _run_yara(tmp_path: str) -> list[str]:
    """Scan APK with YARA rules, return matched rule names."""
    rules_path = os.environ.get("YARA_RULES_PATH", "/app/yara_rules")
    if not os.path.isdir(rules_path):
        return []
    try:
        import yara  # noqa: PLC0415
        rules = yara.compile(rules_path)
        matches = rules.match(tmp_path)
        return [m.rule for m in matches]
    except Exception as exc:
        logger.warning("YARA scan failed: %s", exc)
        return []


def _run_phash_brand_check(tmp_path: str, db, precomputed_phash: str | None = None) -> dict[str, Any]:
    """
    Compare app icon pHash against golden_master table.

    Icon extraction is delegated to DeepAnalysisService.  If a pre-computed
    phash string is passed (from deep analysis), we skip re-extraction.
    """
    try:
        import imagehash  # noqa: PLC0415
        from PIL import Image  # noqa: PLC0415
        from app.models.golden_master import GoldenMaster  # noqa: PLC0415

        # ── Get phash: use pre-computed if available, else extract now ────────
        phash: str | None = precomputed_phash
        if not phash:
            # Fallback: extract via DeepAnalysisService
            from app.services.analysis.deep_analysis_service import (  # noqa: PLC0415
                get_deep_analysis_service,
            )
            phash = get_deep_analysis_service().extract_icon_phash(tmp_path)

        if not phash:
            return {}

        # ── Compare against all golden_master entries ─────────────────────────
        masters = db.execute(select(GoldenMaster)).scalars().all()
        best_match = None
        best_score = 0.0
        for gm in masters:
            if not gm.icon_phash:
                continue
            try:
                diff = imagehash.hex_to_hash(phash) - imagehash.hex_to_hash(gm.icon_phash)
                similarity = max(0.0, 1.0 - diff / 64.0)
                if similarity > best_score:
                    best_score = similarity
                    best_match = gm
            except Exception:
                continue

        return {
            "phash": phash,
            "best_match_brand": best_match.brand_name if best_match else None,
            "best_match_package": best_match.package_name if best_match else None,
            "similarity": round(best_score, 4),
        }
    except Exception as exc:
        logger.warning("pHash brand check failed: %s", exc)
        return {}


def _calculate_risk(
    andro: dict, mobsf: dict, yara_matches: list,
    apkid: dict, brand: dict,
) -> tuple[float, str, list[dict]]:
    """Composite risk scorer — returns (score 0-100, level, factor list)."""
    DANGEROUS_PERMS = {
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.CAMERA",
        "android.permission.READ_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
    }
    score = 0.0
    factors: list[dict] = []

    # ── YARA matches — high weight ─────────────────────────────────────────
    for rule in yara_matches:
        score += 20.0
        factors.append({
            "factor_type": "yara_match",
            "description": f"YARA rule matched: {rule}",
            "score_contribution": 20.0,
            "evidence": {"rule": rule},
        })

    # ── Dangerous permissions ──────────────────────────────────────────────
    perms = set(andro.get("permissions", []))
    dangerous = perms & DANGEROUS_PERMS
    if dangerous:
        contrib = min(len(dangerous) * 5.0, 30.0)
        score += contrib
        factors.append({
            "factor_type": "dangerous_permissions",
            "description": f"{len(dangerous)} dangerous permissions declared",
            "score_contribution": contrib,
            "evidence": {"permissions": sorted(dangerous)},
        })

    # ── Self-signed certificate ────────────────────────────────────────────
    if andro.get("cert_self_signed"):
        score += 10.0
        factors.append({
            "factor_type": "self_signed_cert",
            "description": "APK signed with a self-signed certificate",
            "score_contribution": 10.0,
            "evidence": {"subject": andro.get("cert_subject")},
        })

    # ── Icon brand impersonation ───────────────────────────────────────────
    sim = brand.get("similarity", 0.0)
    if sim and sim >= 0.85:
        contrib = min(sim * 30.0, 30.0)
        score += contrib
        factors.append({
            "factor_type": "brand_impersonation",
            "description": (
                f"Icon {sim*100:.0f}% similar to {brand.get('best_match_brand')}"
            ),
            "score_contribution": contrib,
            "evidence": brand,
        })

    # ── APKiD: packer detected ─────────────────────────────────────────────
    packers = apkid.get("packers", []) if isinstance(apkid, dict) else []
    obfuscators = apkid.get("obfuscators", []) if isinstance(apkid, dict) else []
    anti_tricks = apkid.get("anti_analysis_tricks", []) if isinstance(apkid, dict) else []

    if packers:
        score += 20.0
        factors.append({
            "factor_type": "packer_detected",
            "description": f"APKiD detected packer/protector: {', '.join(packers[:3])}",
            "score_contribution": 20.0,
            "evidence": {"packers": packers},
        })
    if obfuscators:
        score += 10.0
        factors.append({
            "factor_type": "obfuscator_detected",
            "description": f"APKiD detected obfuscator: {', '.join(obfuscators[:3])}",
            "score_contribution": 10.0,
            "evidence": {"obfuscators": obfuscators},
        })
    if anti_tricks:
        score += 15.0
        factors.append({
            "factor_type": "anti_analysis",
            "description": f"Anti-analysis tricks detected: {', '.join(anti_tricks[:3])}",
            "score_contribution": 15.0,
            "evidence": {"tricks": anti_tricks},
        })

    # ── Suspicious behavioural patterns (from DeepAnalysisService) ─────────
    susp = andro.get("suspicious_patterns", {})
    HIGH_RISK_PATTERNS = {
        "overlay_attack":      ("overlay_attack",      "Overlay attack pattern detected (TYPE_APPLICATION_OVERLAY)", 20.0),
        "keylogger":           ("keylogger_pattern",    "Keylogger pattern detected (AccessibilityEvent/Location)",  18.0),
        "device_admin":        ("device_admin",         "Device admin receiver implementation detected",             12.0),
        "dynamic_code_loading":("dynamic_code_loading", "Dynamic code loading (DexClassLoader/PathClassLoader)",     15.0),
        "accessibility_service":("accessibility_abuse", "Accessibility service implementation",                     10.0),
        "sms_operations":      ("sms_abuse",            "SMS send/receive pattern detected",                        12.0),
    }
    for pattern_key, (factor_type, desc, contrib) in HIGH_RISK_PATTERNS.items():
        if susp.get(pattern_key):
            score += contrib
            factors.append({
                "factor_type": factor_type,
                "description": desc,
                "score_contribution": contrib,
                "evidence": {"pattern": pattern_key},
            })

    # ── MobSF security score (inverted: low MobSF score = high risk) ───────
    mobsf_score = mobsf.get("score", 100)
    if isinstance(mobsf_score, (int, float)) and mobsf_score < 60:
        contrib = (60 - mobsf_score) * 0.4
        score += contrib
        factors.append({
            "factor_type": "mobsf_low_score",
            "description": f"MobSF security score: {mobsf_score}/100",
            "score_contribution": round(contrib, 1),
            "evidence": {"mobsf_score": mobsf_score},
        })

    score = min(score, 100.0)
    factors.sort(key=lambda f: f["score_contribution"], reverse=True)

    if score >= 90:
        level = "CRITICAL"
    elif score >= settings.RISK_HIGH_THRESHOLD:
        level = "HIGH"
    elif score >= settings.RISK_MEDIUM_THRESHOLD:
        level = "MEDIUM"
    else:
        level = "LOW"

    return round(score, 2), level, factors


def _write_neo4j_nodes(apk_id: str, andro: dict, mobsf: dict) -> None:
    """Write APK + Certificate nodes and SIGNED_BY edge to Neo4j (sync wrapper)."""
    import asyncio  # noqa: PLC0415
    from app.core.neo4j_driver import init_neo4j, get_session, close_neo4j  # noqa: PLC0415
    from app.services import graph_service  # noqa: PLC0415

    async def _run():
        await init_neo4j()
        async with get_session() as session:
            await graph_service.create_or_update_apk_node(session, {
                "sha256": apk_id,   # will be replaced by real sha256 caller-side
                "package_name": andro.get("package_name"),
                "app_name":     andro.get("app_name"),
            })
            if andro.get("cert_sha1"):
                await graph_service.create_or_update_certificate_node(session, {
                    "sha1":           andro["cert_sha1"],
                    "subject_cn":     andro.get("cert_subject"),
                    "is_self_signed": andro.get("cert_self_signed"),
                })
                await graph_service.link_apk_to_certificate(
                    session, apk_id, andro["cert_sha1"]
                )
        await close_neo4j()

    try:
        asyncio.run(_run())
    except Exception as exc:
        logger.warning("Neo4j write failed (non-fatal): %s", exc)


# ===========================================================================
# Task 2 — enrich_domain_task
# ===========================================================================

@celery_app.task(
    name="tasks.enrich_domain_task",
    bind=True,
    queue="enrichment",
    max_retries=3,
    default_retry_delay=30,
    soft_time_limit=110,
    time_limit=120,
    acks_late=True,
)
def enrich_domain_task(self: Task, domain: str, apk_id: str) -> dict[str, Any]:
    """
    Enrich a single domain extracted from an APK.

    Steps:
    1. URLScan.io — submit scan, retrieve verdict
    2. AbuseIPDB   — check resolved IP reputation
    3. PhishTank   — check if domain is known phishing
    4. Update extracted_urls in DB
    5. Update :Domain node in Neo4j
    """
    from app.models.url import ExtractedURL  # noqa: PLC0415

    db = _sync_db_session()
    abuse_score: int | None = None
    is_phishing = False
    urlscan_uuid: str | None = None
    resolved_ip: str | None = None

    try:
        headers_base = {"Content-Type": "application/json"}

        # ── 1. URLScan.io ────────────────────────────────────────────────────
        if settings.URLSCAN_API_KEY:
            try:
                with httpx.Client(timeout=20) as client:
                    sub = client.post(
                        "https://urlscan.io/api/v1/scan/",
                        headers={**headers_base, "API-Key": settings.URLSCAN_API_KEY},
                        json={"url": f"https://{domain}", "visibility": "private"},
                    )
                    if sub.status_code == 200:
                        urlscan_uuid = sub.json().get("uuid")
                        # Give URLScan 15 s to process then fetch result
                        time.sleep(15)
                        if urlscan_uuid:
                            res = client.get(
                                f"https://urlscan.io/api/v1/result/{urlscan_uuid}/",
                                headers={"API-Key": settings.URLSCAN_API_KEY},
                            )
                            if res.status_code == 200:
                                data = res.json()
                                verdicts = data.get("verdicts", {}).get("overall", {})
                                if verdicts.get("malicious"):
                                    is_phishing = True
                                ips = data.get("lists", {}).get("ips", [])
                                resolved_ip = ips[0] if ips else None
            except Exception as exc:
                logger.warning("URLScan failed for %s: %s", domain, exc)

        # ── 2. AbuseIPDB ─────────────────────────────────────────────────────
        if resolved_ip and settings.ABUSEIPDB_API_KEY:
            try:
                with httpx.Client(timeout=10) as client:
                    resp = client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                        params={"ipAddress": resolved_ip, "maxAgeInDays": 90},
                    )
                    if resp.status_code == 200:
                        abuse_score = resp.json().get("data", {}).get("abuseConfidenceScore")
            except Exception as exc:
                logger.warning("AbuseIPDB failed for %s: %s", resolved_ip, exc)

        # ── 3. PhishTank ─────────────────────────────────────────────────────
        if not is_phishing:
            try:
                with httpx.Client(timeout=10) as client:
                    resp = client.post(
                        "https://checkurl.phishtank.com/checkurl/",
                        data={"url": f"https://{domain}", "format": "json"},
                    )
                    if resp.status_code == 200:
                        pt = resp.json()
                        is_phishing = pt.get("results", {}).get("in_database", False) and \
                                      pt.get("results", {}).get("valid", False)
            except Exception as exc:
                logger.warning("PhishTank failed for %s: %s", domain, exc)

        # ── 4. Update DB ──────────────────────────────────────────────────────
        db.execute(
            update(ExtractedURL)
            .where(
                ExtractedURL.apk_id == uuid.UUID(apk_id),
                ExtractedURL.domain == domain,
            )
            .values(
                abuse_score=abuse_score,
                is_known_phishing=is_phishing,
                urlscan_uuid=urlscan_uuid,
                enriched_at=_utcnow(),
            )
        )
        db.commit()

        # ── 5. Update Neo4j Domain + IP nodes ────────────────────────────────
        import asyncio  # noqa: PLC0415
        from app.core.neo4j_driver import init_neo4j, get_session as _neo4j_session, close_neo4j  # noqa: PLC0415
        from app.services import graph_service  # noqa: PLC0415

        async def _update_graph():
            await init_neo4j()
            async with _neo4j_session() as session:
                await graph_service.create_or_update_domain_node(session, {
                    "fqdn":         domain,
                    "abuse_score":  abuse_score,
                    "is_phishing":  is_phishing,
                })
                if resolved_ip:
                    await graph_service.create_or_update_ip_node(session, {
                        "address":      resolved_ip,
                        "abuse_score":  abuse_score,
                    })
                    await graph_service.link_domain_to_ip(session, domain, resolved_ip)
            await close_neo4j()

        try:
            asyncio.run(_update_graph())
        except Exception as exc:
            logger.warning("Neo4j domain update failed (non-fatal): %s", exc)

        return {
            "domain": domain,
            "abuse_score": abuse_score,
            "is_phishing": is_phishing,
            "urlscan_uuid": urlscan_uuid,
            "resolved_ip": resolved_ip,
        }

    except Exception as exc:
        logger.exception("enrich_domain_task failed for %s: %s", domain, exc)
        raise self.retry(exc=exc, countdown=30 * (self.request.retries + 1))

    finally:
        db.close()


# ===========================================================================
# Task 3 — cluster_campaign_task
# ===========================================================================

@celery_app.task(
    name="tasks.cluster_campaign_task",
    bind=True,
    queue="clustering",
    max_retries=2,
    default_retry_delay=120,
    soft_time_limit=280,
    time_limit=300,
    acks_late=True,
)
def cluster_campaign_task(self: Task) -> dict[str, Any]:
    """
    HDBSCAN campaign clustering over all completed APKs.

    Steps:
    1. Load sha256 + minio_path for all complete APKs from DB
    2. Compute TLSH hashes (or load from cache)
    3. Build pairwise distance matrix
    4. Run HDBSCAN
    5. Write campaign assignments to DB (Campaign + APKSample.campaign_id)
    6. Sync assignments to Neo4j (MEMBER_OF edges)
    7. Create Alert for any newly discovered campaign
    """
    import numpy as np  # noqa: PLC0415
    import hdbscan as hdbscan_lib  # noqa: PLC0415

    from app.models.apk_sample import APKSample  # noqa: PLC0415
    from app.models.campaign import Campaign  # noqa: PLC0415
    from app.models.alert import Alert  # noqa: PLC0415

    db = _sync_db_session()

    try:
        # ── 1. Load complete APKs ────────────────────────────────────────────
        apks = db.execute(
            select(APKSample)
            .where(APKSample.analysis_status == "complete")
            .order_by(APKSample.created_at.asc())
        ).scalars().all()

        if len(apks) < 5:
            logger.info("cluster_campaign_task: fewer than 5 complete APKs — skipping.")
            return {"status": "skipped", "reason": "insufficient_samples"}

        # ── 2. Compute TLSH hashes via MinIO download ────────────────────────
        mc = _minio()
        sha256_list = []
        tlsh_hashes = []

        for apk in apks:
            if not apk.minio_path:
                continue
            try:
                import tlsh as tlsh_lib  # noqa: PLC0415
                bucket, key = apk.minio_path.split("/", 1)
                resp = mc.get_object(bucket, key)
                data = resp.read()
                resp.close()
                h = tlsh_lib.hash(data)
                if h and h != "TNULL":
                    sha256_list.append(apk.sha256)
                    tlsh_hashes.append(h)
            except Exception as exc:
                logger.debug("TLSH skipped for %s: %s", apk.sha256, exc)

        if len(tlsh_hashes) < 5:
            return {"status": "skipped", "reason": "insufficient_tlsh"}

        # ── 3. Pairwise distance matrix ──────────────────────────────────────
        n = len(tlsh_hashes)
        dist = np.zeros((n, n), dtype=np.float32)
        try:
            import tlsh as tlsh_lib  # noqa: PLC0415
            for i in range(n):
                for j in range(i + 1, n):
                    d = tlsh_lib.diff(tlsh_hashes[i], tlsh_hashes[j])
                    dist[i, j] = dist[j, i] = float(d)
        except Exception as exc:
            logger.warning("Distance matrix failed: %s", exc)
            return {"status": "failed", "reason": str(exc)}

        # Normalise to [0, 1]
        max_d = dist.max() or 1.0
        dist_norm = dist / max_d

        # ── 4. HDBSCAN ───────────────────────────────────────────────────────
        clusterer = hdbscan_lib.HDBSCAN(
            min_cluster_size=5,
            metric="precomputed",
            cluster_selection_method="eom",
        )
        labels = clusterer.fit_predict(dist_norm)

        # ── 5. Write campaign assignments ────────────────────────────────────
        unique_labels = set(labels.tolist()) - {-1}   # -1 = noise
        new_campaigns: list[str] = []

        for cluster_id in unique_labels:
            idxs = [i for i, l in enumerate(labels.tolist()) if l == cluster_id]
            cluster_sha256s = [sha256_list[i] for i in idxs]

            # Centroid = APK with lowest mean distance to others
            sub = dist_norm[np.ix_(idxs, idxs)]
            centroid_local_idx = int(sub.mean(axis=1).argmin())
            centroid_sha256 = cluster_sha256s[centroid_local_idx]
            centroid_tlsh = tlsh_hashes[sha256_list.index(centroid_sha256)]

            # Find or create Campaign
            label_str = f"cluster_{cluster_id:04d}"
            campaign = db.execute(
                select(Campaign).where(Campaign.label == label_str)
            ).scalar_one_or_none()

            if campaign is None:
                campaign = Campaign(
                    label=label_str,
                    apk_count=len(cluster_sha256s),
                    status="active",
                    tlsh_centroid=centroid_tlsh,
                    first_seen=_utcnow(),
                    last_seen=_utcnow(),
                )
                db.add(campaign)
                db.flush()
                new_campaigns.append(label_str)
            else:
                campaign.apk_count = len(cluster_sha256s)
                campaign.last_seen = _utcnow()
                campaign.tlsh_centroid = centroid_tlsh

            # Assign APKs
            db.execute(
                update(APKSample)
                .where(APKSample.sha256.in_(cluster_sha256s))
                .values(campaign_id=campaign.id)
            )

        db.commit()

        # ── 6. Sync to Neo4j ─────────────────────────────────────────────────
        import asyncio  # noqa: PLC0415
        from app.core.neo4j_driver import init_neo4j, get_session as _ns, close_neo4j  # noqa: PLC0415
        from app.services import graph_service  # noqa: PLC0415

        async def _sync_graph():
            await init_neo4j()
            async with _ns() as session:
                for cluster_id in unique_labels:
                    idxs = [i for i, l in enumerate(labels.tolist()) if l == cluster_id]
                    label_str = f"cluster_{cluster_id:04d}"
                    for i in idxs:
                        await graph_service.assign_campaign(
                            session,
                            apk_sha256=sha256_list[i],
                            campaign_label=label_str,
                            confidence=float(clusterer.probabilities_[i]),
                        )
            await close_neo4j()

        try:
            asyncio.run(_sync_graph())
        except Exception as exc:
            logger.warning("Neo4j campaign sync failed (non-fatal): %s", exc)

        # ── 7. Alert for new campaigns ────────────────────────────────────────
        for label_str in new_campaigns:
            alert = Alert(
                alert_type="new_campaign_detected",
                severity="HIGH",
                title=f"New APK campaign detected: {label_str}",
                description=f"HDBSCAN identified a new campaign '{label_str}'.",
            )
            db.add(alert)
        if new_campaigns:
            db.commit()

        return {
            "status": "complete",
            "total_apks": len(sha256_list),
            "clusters_found": len(unique_labels),
            "new_campaigns": new_campaigns,
        }

    except Exception as exc:
        logger.exception("cluster_campaign_task failed: %s", exc)
        raise self.retry(exc=exc, countdown=120)

    finally:
        db.close()


# ===========================================================================
# Task 4 — check_certstream_task  (Celery Beat: every 5 min)
# ===========================================================================

@celery_app.task(
    name="tasks.check_certstream_task",
    bind=True,
    queue="enrichment",
    max_retries=2,
    default_retry_delay=60,
    soft_time_limit=55,
    time_limit=60,
    acks_late=True,
)
def check_certstream_task(self: Task) -> dict[str, Any]:
    """
    Drain the Redis list "certstream:suspicious_domains" populated by the
    certstream monitor (runs as a separate long-lived process).

    For each suspicious domain:
    1. Create an Alert row in PostgreSQL
    2. Log to structured logger

    The certstream monitor (app/workers/certstream_monitor.py) pushes
    entries as JSON: {"domain": "...", "cn": "...", "ts": "..."}
    """
    from app.models.alert import Alert  # noqa: PLC0415

    r = _redis()
    db = _sync_db_session()
    processed = 0

    try:
        # LRANGE then LTRIM — atomic drain pattern
        raw_entries = r.lrange("certstream:suspicious_domains", 0, 99)
        if raw_entries:
            r.ltrim("certstream:suspicious_domains", len(raw_entries), -1)

        for raw in raw_entries:
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                continue

            domain = entry.get("domain", "unknown")
            cn = entry.get("cn", domain)
            ts = entry.get("ts", _utcnow().isoformat())

            logger.info("CertStream suspicious domain: %s (CN=%s, ts=%s)", domain, cn, ts)

            alert = Alert(
                alert_type="certstream_suspicious_domain",
                severity="MEDIUM",
                title=f"Suspicious certificate transparency entry: {domain}",
                description=(
                    f"CertStream detected domain '{domain}' (CN: {cn}) at {ts}. "
                    "This may indicate a typosquat or brand-impersonation campaign."
                ),
            )
            db.add(alert)
            processed += 1

        if processed:
            db.commit()

        return {"status": "ok", "processed": processed}

    except Exception as exc:
        logger.exception("check_certstream_task failed: %s", exc)
        raise self.retry(exc=exc, countdown=60)

    finally:
        db.close()

