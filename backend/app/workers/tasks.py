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
        
        row = db.execute(select(APKSample.sha256).where(APKSample.id == uuid.UUID(apk_id))).fetchone()
        real_sha256 = row[0] if row else apk_id
        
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
        _write_neo4j_nodes(real_sha256, andro_result, mobsf_result, list(domains_seen))

        # ── 98% Risk score (RiskScoringEngine) ──────────────────────────────
        _set_progress(apk_id, 98, "risk_scoring")
        self.update_state(state="PROGRESS", meta={"pct": 98, "stage": "risk_scoring"})

        from app.services.scoring.risk_engine import get_risk_engine  # noqa: PLC0415
        _engine = get_risk_engine()
        _score_result = _engine.calculate_score({
            "andro":     andro_result,
            "mobsf":     mobsf_result,
            "yara_hits": yara_matches,          # list[{rule_name, severity, …}]
            "apkid":     apkid_result,
            "brand":     brand_result,
            # infra / cert_flags populated async by enrich_domain_task;
            # scoring will re-run if those tasks update the APK row.
            "infra":     {},
            "cert_flags": {},
            "app_name":  (andro_result or {}).get("app_name") or "Unknown App",
        })
        risk_score  = _score_result["total_score"]
        risk_level  = _score_result["risk_level"]
        risk_factors = _score_result["factors"]
        risk_summary = _score_result["summary"]

        # Persist risk factors — map engine field names to DB model columns
        rf_rows = [
            RiskFactor(
                apk_id=uuid.UUID(apk_id),
                factor_type=rf["type"],
                description=rf.get("description"),
                score_contribution=rf["points"],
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
                # ── Clustering fields ─────────────────────────────────────────
                "tlsh_hash":    andro_result.get("tlsh_hash"),
                "icon_phash":   andro_result.get("icon_phash"),
            })
        # Persist Androguard code features for clustering service
        # (class_names, permissions, api_calls from DeepAnalysisService)
        _deep_full = deep.get("deep", {})
        _andro_detail = _deep_full.get("androguard", {})
        _code_features: dict = {
            "class_names": _andro_detail.get("code_features", {}).get("class_names", []),
            "permissions":  _andro_detail.get("package_metadata", {}).get("permissions", []),
            "api_calls":    _andro_detail.get("code_features", {}).get("api_call_frequency", {}),
        }
        if any(_code_features.values()):
            update_vals["analysis_results"] = _code_features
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
                description=risk_summary,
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
    
    # 1. URLs from APKLeaks
    for url in apkleaks_out.get("urls", []):
        domain = url.split("/")[2] if "://" in url else ""
        leaked_urls.append({"url": url, "domain": domain, "url_type": "unknown"})
        
    # 2. URLs from Androguard (string extraction)
    andro_urls = full.get("androguard", {}).get("code_features", {}).get("urls", [])
    for url in andro_urls:
        # Avoid duplicating URLs already found by APKLeaks
        if not any(u["url"] == url for u in leaked_urls):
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


def _write_neo4j_nodes(sha256: str, andro: dict, mobsf: dict, domains: list[str]) -> None:
    """Write APK + Certificate nodes and SIGNED_BY/CALLS edges to Neo4j (sync wrapper)."""
    import asyncio  # noqa: PLC0415
    from app.core.neo4j_driver import init_neo4j, get_session, close_neo4j  # noqa: PLC0415
    from app.services import graph_service  # noqa: PLC0415

    async def _run():
        await init_neo4j()
        async with get_session() as session:
            await graph_service.create_or_update_apk_node(session, {
                "sha256": sha256,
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
                    session, sha256, andro["cert_sha1"]
                )
            for domain in domains:
                await graph_service.create_or_update_domain_node(session, {
                    "fqdn": domain,
                })
                await graph_service.link_apk_to_domain(
                    session, sha256, domain, call_type="unknown"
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

    Delegates the ML work to CampaignClusteringService which:
      1. Loads APKs from PostgreSQL (tlsh_hash + analysis_results columns)
      2. Computes combined TLSH + code-feature distance matrix
         (0.6 × TLSH + 0.4 × code-features)
      3. Runs HDBSCAN (min_cluster_size=2, min_samples=1, metric='precomputed')
      4. Persists new/updated Campaign records and MEMBER_OF edges in Neo4j
      5. Generates alerts for new campaigns and cluster growth events
      6. Returns summary dict

    The Celery worker is synchronous; async Neo4j calls are bridged via
    asyncio.run().
    """
    import asyncio  # noqa: PLC0415
    import numpy as np  # noqa: PLC0415

    from app.models.apk_sample import APKSample  # noqa: PLC0415
    from app.models.campaign import Campaign  # noqa: PLC0415
    from app.models.alert import Alert  # noqa: PLC0415
    from app.services.ml.clustering_service import CampaignClusteringService  # noqa: PLC0415

    db = _sync_db_session()

    try:
        # ── 1. Load all complete APKs ────────────────────────────────────────
        all_apks: list[APKSample] = db.execute(
            select(APKSample)
            .where(APKSample.analysis_status == "complete")
            .order_by(APKSample.created_at.asc())
        ).scalars().all()

        if len(all_apks) < 2:
            logger.info(
                "cluster_campaign_task: only %d complete APK(s) — skipping.",
                len(all_apks),
            )
            return {
                "status": "skipped",
                "reason": "insufficient_samples",
                "total_apks": len(all_apks),
            }

        # ── 2. Build record dicts from DB columns (no MinIO re-download) ─────
        apk_records: list[dict[str, Any]] = []
        for s in all_apks:
            ar = s.analysis_results or {}
            apk_records.append({
                "sha256":       s.sha256,
                "tlsh_hash":    s.tlsh_hash,          # populated by analyze_apk_task
                "minio_path":   s.minio_path,
                "campaign_id":  str(s.campaign_id) if s.campaign_id else None,
                "app_name":     s.app_name,
                "package_name": s.package_name,
                "risk_score":   s.risk_score or 0.0,
                # Code features (from analysis_results JSONB, stored at analysis time)
                "class_names":  ar.get("class_names", []),
                "permissions":  ar.get("permissions", []),
                "api_calls":    ar.get("api_calls", {}),
            })

        # ── 3. Compute distance matrices ─────────────────────────────────────
        svc = CampaignClusteringService()
        tlsh_dist = svc.compute_tlsh_matrix(apk_records)
        code_dist = svc.compute_code_feature_similarity(apk_records)

        # Combined: 60% TLSH + 40% code-feature similarity
        combined = (0.6 * tlsh_dist + 0.4 * code_dist).astype(np.float32)
        np.fill_diagonal(combined, 0.0)

        # ── 4. Run HDBSCAN ───────────────────────────────────────────────────
        labels = svc.run_hdbscan(combined)
        n_clusters = int(labels.max()) + 1

        logger.info(
            "cluster_campaign_task: %d APKs → %d clusters, %d noise.",
            len(all_apks), n_clusters, int((labels == -1).sum()),
        )

        # ── 5. Persist cluster assignments ───────────────────────────────────
        new_count     = 0
        updated_count = 0
        alerts_count  = 0
        cluster_summary: list[dict] = []

        for cluster_id in range(n_clusters):
            member_indices = [i for i, lb in enumerate(labels) if lb == cluster_id]
            if not member_indices:
                continue

            member_records = [apk_records[i] for i in member_indices]
            member_sha256s = [r["sha256"] for r in member_records]
            member_samples = [all_apks[i] for i in member_indices]

            # Centroid = APK with minimum average distance to all cluster peers
            sub_dist = combined[np.ix_(member_indices, member_indices)]
            avg_dists = sub_dist.mean(axis=1)
            centroid_local = int(avg_dists.argmin())
            centroid_sha256 = member_records[centroid_local]["sha256"]
            centroid_sample = member_samples[centroid_local]
            centroid_tlsh = centroid_sample.tlsh_hash

            # Calculate average TLSH similarity for explain_cluster_with_evidence
            avg_tlsh_dist = float(sub_dist.mean())
            avg_tlsh_sim = max(0.0, 1.0 - avg_tlsh_dist)

            # Check for existing campaign (any member already assigned)
            existing_campaign: Campaign | None = None
            for s in member_samples:
                if s.campaign_id:
                    existing_campaign = db.get(Campaign, s.campaign_id)
                    if existing_campaign:
                        break

            if existing_campaign:
                prev_count = existing_campaign.apk_count
                existing_campaign.apk_count = len(member_sha256s)
                existing_campaign.last_seen = _utcnow()
                if centroid_tlsh:
                    existing_campaign.tlsh_centroid = centroid_tlsh
                db.flush()
                updated_count += 1

                # Alert for each new APK that joined the cluster
                if len(member_sha256s) > prev_count:
                    newly_joined = [
                        r for r in member_records
                        if r.get("campaign_id") != str(existing_campaign.id)
                    ]
                    for rec in newly_joined:
                        new_member_sample = next(
                            (s for s in member_samples if s.sha256 == rec["sha256"]), None
                        )
                        explanation = svc.explain_cluster_with_evidence(
                            member_sha256s,
                            tlsh_similarity=avg_tlsh_sim,
                        )
                        db.add(Alert(
                            alert_type="campaign_growth",
                            severity="HIGH",
                            title=f"Campaign {existing_campaign.label} grew",
                            description=(
                                f"New APK {rec['sha256'][:12]}… joined campaign "
                                f"{existing_campaign.label}. "
                                f"Total members: {len(member_sha256s)}. "
                                f"{explanation}"
                            ),
                            related_apk_id=new_member_sample.id if new_member_sample else None,
                            related_campaign_id=existing_campaign.id,
                        ))
                        alerts_count += 1

                campaign = existing_campaign

            else:
                # New campaign — label derived from centroid sha256 prefix
                short = centroid_sha256[:8].upper()
                label = f"CAMP-{short}-{cluster_id:04d}"
                campaign = Campaign(
                    label=label,
                    apk_count=len(member_sha256s),
                    first_seen=_utcnow(),
                    last_seen=_utcnow(),
                    status="active",
                    tlsh_centroid=centroid_tlsh,
                )
                db.add(campaign)
                db.flush()
                new_count += 1

                explanation = svc.explain_cluster_with_evidence(
                    member_sha256s,
                    tlsh_similarity=avg_tlsh_sim,
                )
                db.add(Alert(
                    alert_type="new_campaign_detected",
                    severity="CRITICAL" if len(member_sha256s) >= 3 else "HIGH",
                    title=f"New fraud campaign detected: {campaign.label}",
                    description=(
                        f"HDBSCAN identified a new campaign with "
                        f"{len(member_sha256s)} related APKs. "
                        f"Centroid: {centroid_sha256[:16]}…  "
                        f"{explanation}"
                    ),
                    related_campaign_id=campaign.id,
                ))
                alerts_count += 1

            # Assign campaign FK to all cluster members
            for s in member_samples:
                s.campaign_id = campaign.id
            db.flush()

            cluster_summary.append({
                "cluster_id":      cluster_id,
                "label":           campaign.label,
                "member_count":    len(member_sha256s),
                "centroid_sha256": centroid_sha256,
                "is_new":          existing_campaign is None,
                "avg_similarity":  round(avg_tlsh_sim, 3),
            })

        db.commit()
        logger.info(
            "cluster_campaign_task: %d new campaigns, %d updated, %d alerts created.",
            new_count, updated_count, alerts_count,
        )

        # ── 6. Sync MEMBER_OF edges to Neo4j ──────────────────────────────────
        from app.core.neo4j_driver import init_neo4j, get_session as _ns, close_neo4j  # noqa: PLC0415
        from app.services import graph_service  # noqa: PLC0415

        async def _sync_neo4j():
            await init_neo4j()
            async with _ns() as session:
                for entry in cluster_summary:
                    campaign_obj = db.execute(
                        select(Campaign).where(Campaign.label == entry["label"])
                    ).scalar_one_or_none()
                    if campaign_obj:
                        await graph_service.create_or_update_campaign_node(session, {
                            "label":      campaign_obj.label,
                            "apk_count":  campaign_obj.apk_count,
                            "first_seen": (
                                campaign_obj.first_seen.isoformat()
                                if campaign_obj.first_seen else None
                            ),
                            "last_seen":  (
                                campaign_obj.last_seen.isoformat()
                                if campaign_obj.last_seen else None
                            ),
                            "status":     campaign_obj.status,
                        })
                        # Write MEMBER_OF edges for all cluster members
                        for s in all_apks:
                            if s.campaign_id and s.campaign_id == campaign_obj.id:
                                await graph_service.assign_campaign(
                                    session,
                                    apk_sha256=s.sha256,
                                    campaign_label=campaign_obj.label,
                                    confidence=1.0,
                                )
            await close_neo4j()

        try:
            asyncio.run(_sync_neo4j())
        except Exception as exc:
            logger.warning("Neo4j campaign sync failed (non-fatal): %s", exc)

        return {
            "status":            "complete",
            "total_apks":        len(all_apks),
            "clusters_found":    n_clusters,
            "noise_apks":        int((labels == -1).sum()),
            "new_campaigns":     new_count,
            "updated_campaigns": updated_count,
            "alerts_created":    alerts_count,
            "cluster_summary":   cluster_summary,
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

