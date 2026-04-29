"""
llm_explainer.py — Google Gemini-powered explanation service (google-genai SDK).

Provides three types of LLM-generated narratives:

  1. generate_apk_explanation()     — per-APK plain-English analysis for
                                      three audience tiers (investigator /
                                      technical / user)
  2. generate_campaign_summary()    — campaign-level investigative narrative
                                      combining multiple APK summaries
  3. explain_graph_path()           — plain-English interpretation of a
                                      Neo4j relationship path (shared IPs,
                                      shared certs, etc.)

Caching
-------
All results are cached in Redis for 24 hours under a namespaced key so
repeated dashboard requests don't burn API quota.

  APK explanation  : "explain:{sha256}:{audience}"
  Campaign summary : "explain:campaign:{campaign_label}"
  Graph path       : "explain:graph:{path_hash}"

Model
-----
gemini-2.0-flash  (configured via GEMINI_API_KEY in settings)
New SDK: google-genai >= 1.0  (googleapis.github.io/python-genai/)
Max tokens : 400
Temperature: 0.2  (factual, not creative)
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from google import genai
from google.genai import types as genai_types
from google.api_core import exceptions as google_exceptions

import redis as redis_lib

from app.core.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_MODEL        = "gemini-2.0-flash-lite"
_MAX_TOKENS   = 400
_TEMPERATURE  = 0.2
_CACHE_TTL    = 86_400   # 24 hours in seconds

# Human-readable permission → what it enables for an attacker
_PERM_EXPLANATIONS: dict[str, str] = {
    "android.permission.READ_SMS":
        "reads all SMS messages, including OTPs and 2FA codes",
    "android.permission.RECEIVE_SMS":
        "intercepts incoming SMS messages before they are displayed",
    "android.permission.SEND_SMS":
        "sends SMS without user knowledge (premium-rate fraud, spreading malware)",
    "android.permission.RECEIVE_WAP_PUSH":
        "intercepts WAP Push messages used by banks for transaction alerts",
    "android.permission.RECORD_AUDIO":
        "records microphone audio silently",
    "android.permission.CAMERA":
        "accesses camera without user prompt",
    "android.permission.ACCESS_FINE_LOCATION":
        "tracks precise GPS location in real time",
    "android.permission.READ_CONTACTS":
        "harvests full contact list for targeted phishing",
    "android.permission.READ_CALL_LOG":
        "reads call history including bank helpline numbers",
    "android.permission.PROCESS_OUTGOING_CALLS":
        "intercepts outgoing calls (number harvesting, call hijacking)",
    "android.permission.BIND_DEVICE_ADMIN":
        "requests Device Administrator — makes removal extremely difficult",
    "android.permission.SYSTEM_ALERT_WINDOW":
        "draws overlays on top of banking apps to steal credentials",
    "android.permission.BIND_ACCESSIBILITY_SERVICE":
        "can read all screen content and simulate user taps (full remote control)",
    "android.permission.PACKAGE_USAGE_STATS":
        "monitors which apps are open — detects when a banking app is active",
    "android.permission.READ_PHONE_STATE":
        "reads device IMEI and phone number for device fingerprinting",
    "android.permission.RECEIVE_BOOT_COMPLETED":
        "auto-starts on device boot for persistence",
    "android.permission.REQUEST_INSTALL_PACKAGES":
        "silently installs additional APKs (dropper behaviour)",
    "android.permission.WRITE_SETTINGS":
        "modifies system settings (e.g., disables screen lock)",
    "android.permission.USE_BIOMETRIC":
        "can trigger biometric prompts (fingerprint bypass abuse)",
    "android.permission.ANSWER_PHONE_CALLS":
        "automatically answers incoming calls (interception)",
}

# Factor type → brief investigator-friendly label
_FACTOR_LABELS: dict[str, str] = {
    "yara_critical_hit":           "known malware family signature matched",
    "yara_high_hit":               "high-risk behavioral YARA pattern",
    "brand_impersonation_high":    "high-confidence brand impersonation",
    "brand_impersonation_medium":  "possible brand impersonation",
    "sms_read_write":              "SMS interception capability (OTP theft)",
    "accessibility_service":       "Accessibility Service abuse (full screen control)",
    "overlay_attack":              "screen overlay attack (credential phishing)",
    "dynamic_code_loading":        "loads additional code at runtime (dropper)",
    "packer_detected":             "packed/obfuscated binary",
    "anti_analysis":               "anti-analysis / anti-VM tricks",
    "malicious_domain_linked":     "C2 / phishing domain connection",
    "high_abuse_ip":               "known high-abuse IP communication",
    "known_phishing_url":          "embedded known phishing URL",
    "known_bad_certificate":       "signed by previously-flagged certificate",
    "shared_cert_with_malicious":  "certificate shared with confirmed malware",
    "self_signed_cert":            "self-signed certificate (no trusted authority)",
    "hardcoded_credentials":       "hardcoded API keys or secrets",
    "targets_financial_apps":      "references Indian banking app packages",
    "excessive_trackers":          "excessive advertising/tracking SDKs",
    "dangerous_permissions_count": "multiple dangerous permissions",
    "mobsf_low_score":             "low MobSF security score",
}


# ===========================================================================
# LLMExplainerService
# ===========================================================================

class LLMExplainerService:
    """
    Async service wrapping Google Gemini for analyst-ready narratives.

    Usage::

        svc = LLMExplainerService()
        text = await svc.generate_apk_explanation(apk_data, analysis)
    """

    def __init__(self) -> None:
        # Instantiate Gemini client (new SDK — per-instance, thread-safe)
        self._client = genai.Client(api_key=settings.GEMINI_API_KEY)
        self.model_name = _MODEL

    # ------------------------------------------------------------------
    # 1. Per-APK explanation
    # ------------------------------------------------------------------

    async def generate_apk_explanation(
        self,
        apk_data: dict[str, Any],
        analysis: dict[str, Any],
        audience: str = "investigator",
    ) -> str:
        """
        Generate plain-English APK behavior explanation.

        Parameters
        ----------
        apk_data : dict
            Keys: sha256, app_name, package_name, risk_score, risk_level,
                  file_name, version_name (from APKSample row)
        analysis : dict
            Keys: permissions (list[str]), suspicious_patterns (dict),
                  yara_hits (list[dict]), brand (dict),
                  factors (list[dict] from RiskScoringEngine),
                  c2_domains (list[str]), c2_ips (list[str]),
                  smali_snippet (str, optional, max 500 chars),
                  cert_subject (str, optional)
        audience : str
            "investigator" | "technical" | "user"

        Returns
        -------
        str — plain-English explanation, cached in Redis for 24 h.
        """
        sha256   = apk_data.get("sha256") or "unknown"
        audience = audience.lower()
        if audience not in ("investigator", "technical", "user"):
            audience = "investigator"

        cache_key = f"explain:{sha256}:{audience}"

        # ── Check Redis cache first ────────────────────────────────────────
        cached = _redis_get(cache_key)
        if cached:
            logger.debug("LLMExplainer: cache hit for %s:%s", sha256[:12], audience)
            return cached

        # ── Build prompt ───────────────────────────────────────────────────
        system_prompt = _system_prompt(audience)
        user_prompt   = _build_apk_prompt(apk_data, analysis, audience)

        logger.info(
            "LLMExplainer: generating %s explanation for %s via Gemini",
            audience, sha256[:12],
        )

        text = await self._call_gemini(system_prompt, user_prompt)

        # ── Cache result ───────────────────────────────────────────────────
        _redis_set(cache_key, text, ttl=_CACHE_TTL)
        return text

    # ------------------------------------------------------------------
    # 2. Campaign-level narrative
    # ------------------------------------------------------------------

    async def generate_campaign_summary(
        self,
        campaign_data: dict[str, Any],
        apk_summaries: list[str],
    ) -> str:
        """
        Generate a campaign-level investigative narrative.

        Parameters
        ----------
        campaign_data : dict
            Keys: label (str), apk_count (int), first_seen (str ISO),
                  last_seen (str ISO), status (str), tlsh_centroid (str)
        apk_summaries : list[str]
            Individual APK one-liners (from RiskScoringEngine.generate_one_liner
            or short descriptions)

        Returns
        -------
        str — Investigator-ready paragraph describing scale, targets,
              methods, and recommended response actions.
        """
        label = campaign_data.get("label") or "unknown"
        cache_key = f"explain:campaign:{label}"

        cached = _redis_get(cache_key)
        if cached:
            logger.debug("LLMExplainer: cache hit for campaign %s", label)
            return cached

        system_prompt = (
            "You are a senior threat intelligence analyst writing a campaign "
            "brief for law enforcement and incident response teams. "
            "Be factual, specific, and actionable. Use plain English. "
            "Do not speculate beyond the provided data."
        )

        # Truncate APK summaries for token budget
        summaries_text = "\n".join(
            f"  {i+1}. {s}" for i, s in enumerate(apk_summaries[:20])
        )
        if len(apk_summaries) > 20:
            summaries_text += f"\n  … and {len(apk_summaries) - 20} more samples."

        user_prompt = (
            f"Analyse this Android malware campaign and write a 4–5 sentence "
            f"investigative brief covering: campaign scale, likely targets, "
            f"primary attack methods, threat actor sophistication, and 2–3 "
            f"concrete recommended response actions.\n\n"
            f"Campaign label : {label}\n"
            f"Total APK samples: {campaign_data.get('apk_count', len(apk_summaries))}\n"
            f"First seen     : {campaign_data.get('first_seen', 'unknown')}\n"
            f"Last seen      : {campaign_data.get('last_seen', 'unknown')}\n"
            f"Status         : {campaign_data.get('status', 'active')}\n\n"
            f"Sample descriptions:\n{summaries_text}\n\n"
            f"Write the brief now."
        )

        logger.info("LLMExplainer: generating campaign summary for %s via Gemini", label)
        text = await self._call_gemini(system_prompt, user_prompt)
        _redis_set(cache_key, text, ttl=_CACHE_TTL)
        return text

    # ------------------------------------------------------------------
    # 3. Neo4j graph path explanation
    # ------------------------------------------------------------------

    async def explain_graph_path(self, path_data: dict[str, Any]) -> str:
        """
        Explain a Neo4j relationship path in plain English.

        Parameters
        ----------
        path_data : dict
            Keys:
              nodes      : list[{id, type, label, properties}]
              edges      : list[{from, to, relationship, properties}]
              pivot_type : str (e.g. "shared_ip", "shared_cert", "shared_domain")
              summary    : str (optional pre-computed human hint)

        Returns
        -------
        str — 2–3 sentence plain-English explanation of what the shared
              infrastructure connection means for investigators.
        """
        # Build a stable cache key from path content
        path_str  = json.dumps(path_data, sort_keys=True, default=str)
        path_hash = hashlib.sha256(path_str.encode()).hexdigest()[:16]
        cache_key = f"explain:graph:{path_hash}"

        cached = _redis_get(cache_key)
        if cached:
            return cached

        system_prompt = (
            "You are a mobile threat intelligence analyst explaining "
            "network graph relationships to investigators who are not "
            "data scientists. Be clear, concrete, and avoid jargon. "
            "2–3 sentences maximum."
        )

        # Render the path in a human-readable notation
        path_text = _render_graph_path(path_data)
        pivot_type = path_data.get("pivot_type") or "infrastructure"
        hint = path_data.get("summary") or ""

        user_prompt = (
            f"Explain what this shared {pivot_type} connection means for "
            f"a fraud investigation. State clearly whether it suggests the "
            f"same threat actor controls both apps.\n\n"
            f"Graph path:\n{path_text}\n"
            + (f"\nContext hint: {hint}\n" if hint else "")
            + "\nWrite the explanation now."
        )

        logger.info(
            "LLMExplainer: generating graph path explanation (pivot=%s) via Gemini",
            pivot_type,
        )
        text = await self._call_gemini(system_prompt, user_prompt)
        _redis_set(cache_key, text, ttl=_CACHE_TTL)
        return text

    # ------------------------------------------------------------------
    # Internal: Gemini async call (google-genai SDK)
    # ------------------------------------------------------------------

    async def _call_gemini(self, system: str, user: str) -> str:
        """
        Single async call to Gemini via the google-genai SDK.

        Uses client.aio.models.generate_content() which is the recommended
        async path in the 1.x SDK.

        Raises
        ------
        RuntimeError on configuration or API errors.
        """
        if not settings.GEMINI_API_KEY:
            raise RuntimeError(
                "GEMINI_API_KEY is not configured. "
                "Set it in the .env file or environment."
            )

        try:
            response = await self._client.aio.models.generate_content(
                model=self.model_name,
                contents=user,
                config=genai_types.GenerateContentConfig(
                    system_instruction=system,
                    max_output_tokens=_MAX_TOKENS,
                    temperature=_TEMPERATURE,
                ),
            )
            return response.text.strip()

        except google_exceptions.PermissionDenied as exc:
            logger.error("LLMExplainer: Gemini auth failed (invalid API key): %s", exc)
            raise RuntimeError(f"Gemini authentication failed: {exc}") from exc

        except google_exceptions.ResourceExhausted as exc:
            logger.warning("LLMExplainer: rate limited by Gemini: %s", exc)
            raise RuntimeError("Gemini API rate limit exceeded — retry later.") from exc

        except google_exceptions.InvalidArgument as exc:
            logger.error("LLMExplainer: invalid Gemini request: %s", exc)
            raise RuntimeError(f"Gemini invalid argument: {exc}") from exc

        except google_exceptions.GoogleAPIError as exc:
            logger.error("LLMExplainer: Gemini API error: %s", exc)
            raise RuntimeError(f"Gemini API error: {exc}") from exc

        except Exception as exc:
            logger.exception("LLMExplainer: unexpected error calling Gemini: %s", exc)
            raise RuntimeError(f"LLM call failed: {exc}") from exc


# ===========================================================================
# Prompt builders
# ===========================================================================

def _system_prompt(audience: str) -> str:
    """Return the system prompt for the given audience tier."""
    if audience == "investigator":
        return (
            "You are a senior mobile malware analyst writing a brief for "
            "law enforcement. Analyze this Android APK and write a 3–4 sentence "
            "non-technical explanation of: what it does, what data it steals, "
            "who it targets, and how it might be used in financial fraud. "
            "Be specific and factual, avoid speculation. "
            "If it matches a known fraud campaign pattern, name it."
        )
    if audience == "technical":
        return (
            "You are a senior Android security engineer writing an internal "
            "threat report. Analyze this APK and produce a concise 4–5 sentence "
            "technical summary covering: behavioral capabilities (permissions, "
            "accessibility abuse, overlays, SMS interception), code obfuscation "
            "or packing, network IOCs (domains/IPs), and YARA signatures matched. "
            "Use security terminology appropriate for a SOC analyst."
        )
    # audience == "user"
    return (
        "You are a consumer protection advisor helping a non-technical person "
        "understand why an app on their phone is dangerous. "
        "Write 2–3 short, plain-English sentences explaining what the app does "
        "without using technical jargon. Tell them what personal information is "
        "at risk and what they should do immediately."
    )


def _build_apk_prompt(
    apk_data: dict[str, Any],
    analysis: dict[str, Any],
    audience: str,
) -> str:
    """Assemble the user-turn prompt for APK explanation."""
    app_name     = apk_data.get("app_name") or "Unknown"
    package_name = apk_data.get("package_name") or "unknown.package"
    risk_score   = apk_data.get("risk_score") or 0
    risk_level   = apk_data.get("risk_level") or "UNKNOWN"
    version      = apk_data.get("version_name") or "?"
    sha256       = (apk_data.get("sha256") or "")[:16]

    # ── Permissions (top 5 dangerous, with human explanations) ────────────
    all_perms    = analysis.get("permissions") or []
    danger_perms = [p for p in all_perms if p in _PERM_EXPLANATIONS][:5]
    perm_lines   = "\n".join(
        f"  • {p.split('.')[-1]}: {_PERM_EXPLANATIONS[p]}"
        for p in danger_perms
    ) or "  None identified."

    # ── Suspicious behaviours ──────────────────────────────────────────────
    susp = analysis.get("suspicious_patterns") or {}
    susp_active  = [k for k, v in susp.items() if v]
    susp_text    = ", ".join(susp_active) if susp_active else "none detected"

    # ── YARA matches ───────────────────────────────────────────────────────
    yara_hits = analysis.get("yara_hits") or []
    yara_lines = "\n".join(
        f"  • [{h.get('severity','?')}] {h.get('rule_name','?')}: "
        f"{h.get('description','')[:80]}"
        + (f" (targets: {h['targeted_brands']})" if h.get("targeted_brands") else "")
        for h in yara_hits[:5]
    ) or "  No matches."

    # ── Brand impersonation ────────────────────────────────────────────────
    brand = analysis.get("brand") or {}
    brand_text = "none"
    if brand.get("similarity", 0) >= 0.75:
        brand_text = (
            f"{brand.get('best_match_brand', 'unknown brand')} "
            f"({int(brand.get('similarity', 0) * 100)}% icon similarity)"
        )

    # ── Network IOCs ───────────────────────────────────────────────────────
    c2_domains = (analysis.get("c2_domains") or [])[:5]
    c2_ips     = (analysis.get("c2_ips") or [])[:5]
    ioc_text   = ""
    if c2_domains:
        ioc_text += "  Domains: " + ", ".join(c2_domains) + "\n"
    if c2_ips:
        ioc_text += "  IPs: " + ", ".join(c2_ips)
    ioc_text = ioc_text.strip() or "none"

    # ── Risk factors summary ───────────────────────────────────────────────
    factors = analysis.get("factors") or []
    factor_lines = "\n".join(
        f"  [{f['points']:4.1f} pts] {_FACTOR_LABELS.get(f['type'], f['type'])}"
        for f in sorted(factors, key=lambda x: x.get("points", 0), reverse=True)[:8]
    ) or "  None recorded."

    # ── Optional smali snippet ─────────────────────────────────────────────
    smali_text = ""
    snippet = analysis.get("smali_snippet") or ""
    if snippet and risk_score >= 70:
        smali_text = f"\nSuspicious code snippet (truncated to 500 chars):\n{snippet[:500]}\n"

    # ── Assemble ───────────────────────────────────────────────────────────
    detail_level = (
        "Include technical detail (class names, API patterns)."
        if audience == "technical"
        else "Keep language non-technical." if audience == "user"
        else "Focus on investigative impact and data-theft vectors."
    )

    return (
        f"APK Analysis Report\n"
        f"{'=' * 40}\n"
        f"App name        : {app_name}\n"
        f"Package         : {package_name}\n"
        f"Version         : {version}\n"
        f"SHA-256 (prefix): {sha256}…\n"
        f"Risk score      : {risk_score}/100  ({risk_level})\n\n"
        f"Dangerous permissions (top 5):\n{perm_lines}\n\n"
        f"Suspicious behaviours: {susp_text}\n\n"
        f"YARA signatures:\n{yara_lines}\n\n"
        f"Brand impersonation: {brand_text}\n\n"
        f"Network IOCs:\n{ioc_text}\n\n"
        f"Risk factor breakdown:\n{factor_lines}\n"
        f"{smali_text}\n"
        f"Instructions: {detail_level}\n"
        f"Write the explanation now."
    )


# ===========================================================================
# Graph path renderer
# ===========================================================================

def _render_graph_path(path_data: dict[str, Any]) -> str:
    """
    Convert a path_data dict into a readable ASCII graph notation.

    Expected format::

        {
          "nodes": [
            {"id": "APK_A", "type": "APK",    "label": "SBI Fake"},
            {"id": "dom1",  "type": "Domain", "label": "phish.xyz"},
            {"id": "ip1",   "type": "IP",     "label": "45.1.2.3"},
          ],
          "edges": [
            {"from": "APK_A", "to": "dom1", "relationship": "CALLS"},
            {"from": "dom1",  "to": "ip1",  "relationship": "RESOLVES_TO"},
          ]
        }
    """
    nodes = {n["id"]: n for n in (path_data.get("nodes") or [])}
    edges = path_data.get("edges") or []

    if not edges:
        return "(empty path)"

    # Build chain from edges
    lines: list[str] = []
    for edge in edges:
        src = nodes.get(edge.get("from", ""), {})
        dst = nodes.get(edge.get("to", ""), {})
        rel = edge.get("relationship", "→")
        src_label = src.get("label") or src.get("id") or "?"
        dst_label = dst.get("label") or dst.get("id") or "?"
        src_type  = src.get("type") or ""
        dst_type  = dst.get("type") or ""
        lines.append(
            f"  [{src_type}] {src_label}  ─[{rel}]→  [{dst_type}] {dst_label}"
        )

    return "\n".join(lines)


# ===========================================================================
# Redis helpers (sync — wraps async context cleanly for service use)
# ===========================================================================

def _redis_client() -> redis_lib.Redis:
    return redis_lib.from_url(settings.REDIS_URL, decode_responses=True)


def _redis_get(key: str) -> str | None:
    try:
        r = _redis_client()
        return r.get(key)
    except Exception as exc:
        logger.debug("Redis GET failed for %s: %s", key, exc)
        return None


def _redis_set(key: str, value: str, ttl: int = _CACHE_TTL) -> None:
    try:
        r = _redis_client()
        r.setex(key, ttl, value)
    except Exception as exc:
        logger.debug("Redis SET failed for %s: %s", key, exc)


# ===========================================================================
# Module-level singleton
# ===========================================================================

_service_instance: LLMExplainerService | None = None


def get_llm_explainer() -> LLMExplainerService:
    """
    Return the module-level LLMExplainerService singleton.

    Raises RuntimeError if GEMINI_API_KEY is not set.
    """
    global _service_instance
    if _service_instance is None:
        if not settings.GEMINI_API_KEY:
            raise RuntimeError(
                "LLMExplainerService requires GEMINI_API_KEY to be set "
                "in the environment or .env file."
            )
        _service_instance = LLMExplainerService()
    return _service_instance
