"""
risk_engine.py — Transparent, explainable APK risk scoring engine.

Design principles
-----------------
* Every point awarded is traceable to a named factor in SCORING_WEIGHTS.
* Scoring is additive but capped at 100.
* Hard floors are applied after addition (YARA critical → min 50,
  brand impersonation + malicious infra → min 70).
* A minimum floor of 10 applies to any APK that completed analysis
  (ensures "no data" never scores as safe as a fully clean sample).
* The engine is stateless — it accepts a unified analysis_results dict
  and returns a plain dict.  No DB writes here; persisting RiskFactor
  rows is the caller's responsibility (see tasks.py).

Input contract (analysis_results dict keys)
-------------------------------------------
andro       : dict   — from DeepAnalysisService.run_full_pipeline()["summary"]
               Keys used: permissions (list), cert_self_signed (bool),
               cert_sha1 (str), cert_subject (str), suspicious_patterns (dict),
               packers (list), obfuscators (list), anti_analysis (list),
               aws_keys_found (bool), severity_flags (list)

mobsf       : dict   — from MobSFService / _run_mobsf()
               Keys used: score (int 0-100), findings (dict)

yara_hits   : list   — from YARAService.scan_apk()
               Each item: {rule_name, severity ("CRITICAL"|"HIGH"|…),
                           description, targeted_brands}

apkid       : dict   — from DeepAnalysisService.run_apkid()
               Keys used: packers (list), obfuscators (list),
                          anti_analysis_tricks (list)

brand       : dict   — from _run_phash_brand_check()
               Keys used: similarity (float 0-1), best_match_brand (str)

infra       : dict   — optional, from enrich_domain_task results
               Keys used: malicious_domains (list[str]),
                          high_abuse_ips (list[str]),
                          phishing_urls (list[str])

cert_flags  : dict   — optional, from DB cert lookup
               Keys used: is_known_malicious (bool),
                          shared_with_malicious (bool)

app_name    : str    — display name for generate_one_liner()
"""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Scoring weight table
# ---------------------------------------------------------------------------

SCORING_WEIGHTS: dict[str, tuple[int, str]] = {
    # (max_points, factor_description)
    # ── Permissions / behaviour ─────────────────────────────────────────────
    "dangerous_permissions_count":  (15, "Dangerous permission abuse"),
    "sms_read_write":               (10, "SMS access (OTP theft risk)"),
    "accessibility_service":        (10, "Accessibility service abuse"),
    "overlay_attack":               (10, "Screen overlay capability"),
    "dynamic_code_loading":         (8,  "Runtime code loading"),
    "packer_detected":              (5,  "APK obfuscation/packing"),
    "anti_analysis":                (5,  "Anti-analysis techniques"),
    # ── Signature / YARA ────────────────────────────────────────────────────
    "yara_critical_hit":            (25, "Known malware family signature"),
    "yara_high_hit":                (15, "High-risk behavioral pattern"),
    # ── Brand impersonation ──────────────────────────────────────────────────
    "brand_impersonation_high":     (20, "High confidence brand impersonation"),
    "brand_impersonation_medium":   (10, "Possible brand impersonation"),
    # ── Infrastructure intelligence ──────────────────────────────────────────
    "malicious_domain_linked":      (15, "Connects to known malicious domain"),
    "high_abuse_ip":                (10, "Communicates with high-abuse IP"),
    "known_phishing_url":           (15, "Contains known phishing URL"),
    # ── Certificate signals ──────────────────────────────────────────────────
    "known_bad_certificate":        (10, "Signed by previously-flagged cert"),
    "shared_cert_with_malicious":   (8,  "Certificate shared with known malware"),
    "self_signed_cert":             (3,  "Self-signed certificate"),
    # ── Secrets / data leakage ───────────────────────────────────────────────
    "hardcoded_credentials":        (8,  "Hardcoded API keys or secrets"),
    # ── Targeting context ────────────────────────────────────────────────────
    "targets_financial_apps":       (5,  "References financial app package names"),
    "excessive_trackers":           (3,  "Excessive tracking/ad SDKs"),
}

# ---------------------------------------------------------------------------
# Indian financial app package names (used by targets_financial_apps rule)
# ---------------------------------------------------------------------------
_FINANCIAL_PACKAGES = frozenset({
    "com.sbi.SBIFreedomPlus",
    "com.sbi.SBIBankingAnywhere",
    "com.hdfc.mobilebankingapp",
    "com.mobikwik_new",
    "com.csam.icici.bank.imobile",
    "com.snapwork.hdfc",
    "net.one97.paytm",
    "com.phonepe.app",
    "com.google.android.apps.nbu.paisa.user",
    "in.amazon.mShop.android.shopping",
    "com.amazon.mShop.android.shopping",
    "in.gov.uidai.mAadhaarPlus",
    "com.npci.upiapp",
    "com.rbi.kehachhori",
    "com.axis.mobile",
    "com.indusind.mobile",
    "com.kotak.mahindra.kotak.banking.android",
    "com.pnb.android",
    "com.infrasofttech.centralBankMobile",
    "com.bankofbaroda.mpassbook",
    "com.yubl.android",
    "com.freecharge.android",
    "com.mobikwik_new",
})

# Permissions unambiguously associated with OTP/SMS theft
_SMS_PERMS = frozenset({
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
})

# Full set of dangerous permissions (used by dangerous_permissions_count)
_DANGEROUS_PERMS = frozenset({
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
    "android.permission.WRITE_SETTINGS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.USE_BIOMETRIC",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.MANAGE_OWN_CALLS",
})

# Floor rules
_FLOOR_ANY_APK       = 10    # any completed APK gets at least this
_FLOOR_YARA_CRITICAL = 50    # YARA critical hit → minimum score
_FLOOR_BRAND_INFRA   = 70    # brand impersonation + any malicious infra

# Risk thresholds (must match config.py RISK_HIGH_THRESHOLD / RISK_MEDIUM_THRESHOLD)
_THRESHOLD_CRITICAL = 90
_THRESHOLD_HIGH     = 70
_THRESHOLD_MEDIUM   = 40


# ===========================================================================
class RiskScoringEngine:
    """
    Transparent, explainable APK risk scorer.

    Usage::

        engine = RiskScoringEngine()
        result = engine.calculate_score(analysis_results)
        # result = {total_score, risk_level, factors, summary}

    The engine is stateless and thread-safe; one instance can be shared
    across the Celery worker pool.
    """

    # ------------------------------------------------------------------
    # 1. Main entry point
    # ------------------------------------------------------------------

    def calculate_score(self, analysis_results: dict[str, Any]) -> dict[str, Any]:
        """
        Walk through all analysis results and apply scoring weights.

        Parameters
        ----------
        analysis_results : dict
            Unified dict with keys: andro, mobsf, yara_hits, apkid,
            brand, infra, cert_flags, app_name.
            Any missing key is treated as an empty dict/list/str.

        Returns
        -------
        dict::

            {
                total_score : int   (0–100),
                risk_level  : str   ("LOW" | "MEDIUM" | "HIGH" | "CRITICAL"),
                factors     : list of {
                                  type, description, points, evidence
                              },
                summary     : str,  # one-liner for dashboard
            }
        """
        andro      = analysis_results.get("andro") or {}
        mobsf      = analysis_results.get("mobsf") or {}
        yara_hits  = analysis_results.get("yara_hits") or []
        apkid      = analysis_results.get("apkid") or {}
        brand      = analysis_results.get("brand") or {}
        infra      = analysis_results.get("infra") or {}
        cert_flags = analysis_results.get("cert_flags") or {}
        app_name   = analysis_results.get("app_name") or "Unknown App"

        score: float = 0.0
        factors: list[dict[str, Any]] = []

        def _add(factor_key: str, points: float, evidence: dict) -> None:
            """Award `points` for `factor_key`, capped to its max weight."""
            max_pts, description = SCORING_WEIGHTS[factor_key]
            awarded = min(float(points), float(max_pts))
            if awarded <= 0:
                return
            nonlocal score
            score += awarded
            factors.append({
                "type":        factor_key,
                "description": description,
                "points":      round(awarded, 1),
                "evidence":    evidence,
            })

        # ── 1. YARA hits ───────────────────────────────────────────────────
        critical_yara: list[str] = []
        high_yara: list[str] = []

        for hit in yara_hits:
            severity = (hit.get("severity") or "").upper()
            rule_name = hit.get("rule_name") or hit.get("rule") or "unknown"
            targeted = hit.get("targeted_brands") or ""
            desc = hit.get("description") or rule_name

            if severity == "CRITICAL":
                critical_yara.append(rule_name)
                _add("yara_critical_hit",
                     SCORING_WEIGHTS["yara_critical_hit"][0],
                     {"rule": rule_name, "description": desc,
                      "targeted_brands": targeted})
            elif severity in ("HIGH", "MEDIUM"):
                high_yara.append(rule_name)
                # High: full points. Medium: half points.
                pts = (SCORING_WEIGHTS["yara_high_hit"][0]
                       if severity == "HIGH"
                       else SCORING_WEIGHTS["yara_high_hit"][0] // 2)
                _add("yara_high_hit", pts,
                     {"rule": rule_name, "description": desc,
                      "targeted_brands": targeted})

        # ── 2. Dangerous permissions ────────────────────────────────────────
        perms = set(andro.get("permissions") or [])
        dangerous = perms & _DANGEROUS_PERMS
        if dangerous:
            # Scale: 1 perm → 3 pts, 2 → 6, …, 5+ → cap at max(15)
            pts = min(len(dangerous) * 3.0, SCORING_WEIGHTS["dangerous_permissions_count"][0])
            _add("dangerous_permissions_count", pts,
                 {"count": len(dangerous),
                  "permissions": sorted(dangerous)[:10]})

        # ── 3. SMS read/write (OTP theft) ───────────────────────────────────
        sms_perms = perms & _SMS_PERMS
        if sms_perms:
            _add("sms_read_write",
                 SCORING_WEIGHTS["sms_read_write"][0],
                 {"permissions": sorted(sms_perms)})

        # ── 4. Suspicious behavioural patterns ──────────────────────────────
        susp = andro.get("suspicious_patterns") or {}

        if susp.get("accessibility_service"):
            _add("accessibility_service",
                 SCORING_WEIGHTS["accessibility_service"][0],
                 {"pattern": "accessibility_service_detected"})

        if susp.get("overlay_attack"):
            _add("overlay_attack",
                 SCORING_WEIGHTS["overlay_attack"][0],
                 {"pattern": "TYPE_APPLICATION_OVERLAY_detected"})

        if susp.get("dynamic_code_loading"):
            _add("dynamic_code_loading",
                 SCORING_WEIGHTS["dynamic_code_loading"][0],
                 {"pattern": "DexClassLoader/PathClassLoader_detected"})

        # ── 5. APKiD packer / obfuscator / anti-analysis ───────────────────
        packers     = apkid.get("packers") or []
        obfuscators = apkid.get("obfuscators") or []
        anti_tricks = apkid.get("anti_analysis_tricks") or []

        if packers:
            _add("packer_detected",
                 SCORING_WEIGHTS["packer_detected"][0],
                 {"packers": packers[:5]})

        if anti_tricks:
            _add("anti_analysis",
                 SCORING_WEIGHTS["anti_analysis"][0],
                 {"tricks": anti_tricks[:5]})

        # ── 6. Brand impersonation ──────────────────────────────────────────
        sim          = float(brand.get("similarity") or 0.0)
        brand_name   = brand.get("best_match_brand") or ""
        has_brand_impersonation = False

        if sim >= 0.90:
            has_brand_impersonation = True
            _add("brand_impersonation_high",
                 SCORING_WEIGHTS["brand_impersonation_high"][0],
                 {"similarity": round(sim, 3),
                  "brand": brand_name,
                  "threshold": "≥ 90%"})
        elif sim >= 0.75:
            has_brand_impersonation = True
            # Scale: 0.75→0% to 0.90→100% of medium weight
            frac = (sim - 0.75) / 0.15
            pts = round(frac * SCORING_WEIGHTS["brand_impersonation_medium"][0])
            _add("brand_impersonation_medium", pts,
                 {"similarity": round(sim, 3),
                  "brand": brand_name,
                  "threshold": "75–90%"})

        # ── 7. Infrastructure intelligence ──────────────────────────────────
        malicious_domains = infra.get("malicious_domains") or []
        high_abuse_ips    = infra.get("high_abuse_ips") or []
        phishing_urls     = infra.get("phishing_urls") or []
        has_malicious_infra = False

        if malicious_domains:
            has_malicious_infra = True
            _add("malicious_domain_linked",
                 SCORING_WEIGHTS["malicious_domain_linked"][0],
                 {"domains": malicious_domains[:5]})

        if high_abuse_ips:
            has_malicious_infra = True
            _add("high_abuse_ip",
                 SCORING_WEIGHTS["high_abuse_ip"][0],
                 {"ips": high_abuse_ips[:5]})

        if phishing_urls:
            has_malicious_infra = True
            _add("known_phishing_url",
                 SCORING_WEIGHTS["known_phishing_url"][0],
                 {"urls": phishing_urls[:5]})

        # ── 8. Certificate signals ──────────────────────────────────────────
        if cert_flags.get("is_known_malicious"):
            _add("known_bad_certificate",
                 SCORING_WEIGHTS["known_bad_certificate"][0],
                 {"cert_sha1": andro.get("cert_sha1")})

        if cert_flags.get("shared_with_malicious"):
            _add("shared_cert_with_malicious",
                 SCORING_WEIGHTS["shared_cert_with_malicious"][0],
                 {"cert_sha1": andro.get("cert_sha1")})

        if andro.get("cert_self_signed"):
            _add("self_signed_cert",
                 SCORING_WEIGHTS["self_signed_cert"][0],
                 {"subject": andro.get("cert_subject")})

        # ── 9. Hardcoded credentials (APKLeaks severity flags) ──────────────
        severity_flags = andro.get("severity_flags") or []
        aws_keys_found = andro.get("aws_keys_found") or False
        if aws_keys_found or any(
            "key" in f.lower() or "secret" in f.lower() or "credential" in f.lower()
            for f in severity_flags
        ):
            _add("hardcoded_credentials",
                 SCORING_WEIGHTS["hardcoded_credentials"][0],
                 {"flags": severity_flags[:5], "aws_key": aws_keys_found})

        # ── 10. Targets financial apps (string references in code) ──────────
        string_refs = set(andro.get("string_references") or [])
        fin_hits = string_refs & _FINANCIAL_PACKAGES
        if fin_hits:
            _add("targets_financial_apps",
                 SCORING_WEIGHTS["targets_financial_apps"][0],
                 {"packages": sorted(fin_hits)[:5]})

        # ── 11. Excessive trackers (MobSF tracker_libraries) ────────────────
        tracker_libs = (
            mobsf.get("findings", {}).get("tracker_libraries")
            or mobsf.get("tracker_libraries")
            or []
        )
        if len(tracker_libs) >= 5:
            _add("excessive_trackers",
                 SCORING_WEIGHTS["excessive_trackers"][0],
                 {"trackers": tracker_libs[:10], "count": len(tracker_libs)})

        # ── 12. MobSF security score (inverted) ─────────────────────────────
        mobsf_score = mobsf.get("score") or mobsf.get("security_score") or 100
        if isinstance(mobsf_score, (int, float)) and mobsf_score < 60:
            # Not in SCORING_WEIGHTS — treat as a bonus additive signal
            bonus = round((60 - mobsf_score) * 0.3, 1)
            if bonus > 0:
                score += bonus
                factors.append({
                    "type":        "mobsf_low_score",
                    "description": f"Low MobSF security score ({mobsf_score}/100)",
                    "points":      bonus,
                    "evidence":    {"mobsf_score": mobsf_score},
                })

        # ── Apply floor rules BEFORE capping ────────────────────────────────
        # Floor 1: Any APK that was fully analyzed gets at least 10
        score = max(score, _FLOOR_ANY_APK)

        # Floor 2: YARA critical → minimum 50
        if critical_yara:
            score = max(score, _FLOOR_YARA_CRITICAL)

        # Floor 3: Brand impersonation + ANY malicious infra → minimum 70
        if has_brand_impersonation and has_malicious_infra:
            score = max(score, _FLOOR_BRAND_INFRA)

        # ── Cap at 100 ───────────────────────────────────────────────────────
        score = min(score, 100.0)
        total_score = int(round(score))

        # ── Determine risk level ─────────────────────────────────────────────
        risk_level = _score_to_level(total_score)

        # ── Sort factors by points descending ────────────────────────────────
        factors.sort(key=lambda f: f["points"], reverse=True)

        # ── Generate analyst summary ─────────────────────────────────────────
        summary = self.generate_one_liner(total_score, factors, app_name)

        return {
            "total_score": total_score,
            "risk_level":  risk_level,
            "factors":     factors,
            "summary":     summary,
        }

    # ------------------------------------------------------------------
    # 2. Top-N reasons
    # ------------------------------------------------------------------

    def get_top_reasons(
        self,
        factors: list[dict[str, Any]],
        top_n: int = 3,
    ) -> list[dict[str, Any]]:
        """
        Return the top N risk factors sorted by score contribution.

        Parameters
        ----------
        factors : output of calculate_score()["factors"]
        top_n   : how many to return (default 3)

        Returns
        -------
        list of factor dicts, sorted by points descending.
        """
        return sorted(factors, key=lambda f: f["points"], reverse=True)[:top_n]

    # ------------------------------------------------------------------
    # 3. One-liner narrative
    # ------------------------------------------------------------------

    def generate_one_liner(
        self,
        score: int,
        factors: list[dict[str, Any]],
        app_name: str,
    ) -> str:
        """
        Generate an analyst-friendly one-liner for the dashboard.

        Examples
        --------
        "CRITICAL: SBI YONO impersonator with SMS theft capability
         and known phishing infrastructure (Score: 87/100)"

        "HIGH: Suspicious app with accessibility service abuse and
         runtime code loading (Score: 72/100)"
        """
        level = _score_to_level(score)
        top = self.get_top_reasons(factors, top_n=3)

        # Build a human-readable phrase for each top reason
        phrases: list[str] = []
        for f in top:
            ftype = f["type"]
            ev    = f.get("evidence") or {}

            if ftype == "yara_critical_hit":
                rule = ev.get("rule", "unknown malware family")
                brands = ev.get("targeted_brands", "")
                phrase = f"matches {rule}" + (f" (targets: {brands})" if brands else "")
            elif ftype == "yara_high_hit":
                phrase = f"high-risk YARA pattern: {ev.get('rule', 'unknown')}"
            elif ftype == "brand_impersonation_high":
                brand = ev.get("brand", "financial app")
                sim   = int(float(ev.get("similarity", 0)) * 100)
                phrase = f"impersonates {brand} ({sim}% icon match)"
            elif ftype == "brand_impersonation_medium":
                brand = ev.get("brand", "financial app")
                phrase = f"possible {brand} impersonation"
            elif ftype == "sms_read_write":
                phrase = "SMS read/send capability (OTP theft risk)"
            elif ftype == "accessibility_service":
                phrase = "Accessibility Service abuse"
            elif ftype == "overlay_attack":
                phrase = "screen overlay (credential theft)"
            elif ftype == "malicious_domain_linked":
                domains = ev.get("domains", [])
                phrase = "connects to malicious C2" + (
                    f" ({domains[0]})" if domains else ""
                )
            elif ftype == "known_phishing_url":
                phrase = "contains known phishing URL"
            elif ftype == "high_abuse_ip":
                phrase = "communicates with high-abuse IP"
            elif ftype == "packer_detected":
                phrase = f"packed/obfuscated ({', '.join(ev.get('packers', [])[:2])})"
            elif ftype == "anti_analysis":
                phrase = "anti-analysis techniques detected"
            elif ftype == "dynamic_code_loading":
                phrase = "loads code at runtime"
            elif ftype == "known_bad_certificate":
                phrase = "signed with a previously-flagged certificate"
            elif ftype == "shared_cert_with_malicious":
                phrase = "certificate shared with known malware"
            elif ftype == "self_signed_cert":
                phrase = "self-signed certificate"
            elif ftype == "hardcoded_credentials":
                phrase = "hardcoded API keys or secrets"
            elif ftype == "targets_financial_apps":
                phrase = "references Indian banking app packages"
            elif ftype == "excessive_trackers":
                phrase = f"excessive ad/tracking SDKs ({ev.get('count', '5+')})"
            elif ftype == "dangerous_permissions_count":
                cnt = ev.get("count", "multiple")
                phrase = f"{cnt} dangerous permissions"
            else:
                phrase = f["description"].lower()

            phrases.append(phrase)

        # Assemble the one-liner
        app = app_name or "Unknown App"
        if phrases:
            details = "; ".join(phrases)
            line = f"{level}: {app} — {details} (Score: {score}/100)"
        else:
            line = f"{level}: {app} — analysis complete (Score: {score}/100)"

        return line


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _score_to_level(score: int) -> str:
    if score >= _THRESHOLD_CRITICAL:
        return "CRITICAL"
    if score >= _THRESHOLD_HIGH:
        return "HIGH"
    if score >= _THRESHOLD_MEDIUM:
        return "MEDIUM"
    return "LOW"


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_engine_instance: RiskScoringEngine | None = None


def get_risk_engine() -> RiskScoringEngine:
    """
    Return the module-level RiskScoringEngine singleton.

    The engine is stateless, so one shared instance is safe for the
    entire Celery worker process.
    """
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = RiskScoringEngine()
    return _engine_instance
