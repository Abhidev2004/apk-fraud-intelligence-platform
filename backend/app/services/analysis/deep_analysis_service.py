"""
deep_analysis_service.py — Deep static analysis pipeline.

Tools used
----------
* Androguard 3.3.5  — DEX/manifest parsing, certificate extraction
* APKLeaks          — Secret/URL regex leakage scanner (subprocess)
* APKiD             — Packer / obfuscator / compiler fingerprinting (Python API)
* TLSH              — Fuzzy hash for similarity clustering
* imagehash + PIL   — Perceptual icon hash for brand impersonation detection

All methods are synchronous (called from Celery workers).
Every method handles its own exceptions and returns partial results rather
than raising — the pipeline is designed to be fault-tolerant.
"""
from __future__ import annotations

import base64
import collections
import hashlib
import io
import json
import logging
import os
import re
import subprocess
import tempfile
import zipfile
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Compiled regexes (module-level for performance)
# ---------------------------------------------------------------------------

_RE_URL = re.compile(r"https?://[^\s\"'<>]{4,}", re.IGNORECASE)
_RE_IP = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_RE_EMAIL = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_RE_BASE64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

# Suspicious class/method name fragments (lower-case for case-insensitive match)
_SUSPICIOUS_CLASS_FRAGMENTS: dict[str, list[str]] = {
    "reflection": ["java/lang/reflect/Method", "java/lang/reflect/Field",
                   "java/lang/Class"],
    "dynamic_code_loading": ["dalvik/system/DexClassLoader",
                             "dalvik/system/PathClassLoader",
                             "dalvik/system/BaseDexClassLoader"],
    "native_code": ["java/lang/System"],
    "accessibility_service": ["android/accessibilityservice/AccessibilityService"],
    "device_admin": ["android/app/admin/DeviceAdminReceiver",
                     "android/app/admin/DevicePolicyManager"],
    "overlay_attack": ["android/view/WindowManager"],
}

_SUSPICIOUS_METHOD_FRAGMENTS: dict[str, list[str]] = {
    "reflection": ["invoke", "getDeclaredMethod", "getDeclaredField"],
    "native_code": ["loadLibrary", "load"],
    "sms_operations": ["sendTextMessage", "sendMultipartTextMessage",
                       "getMessageBody", "createFromPdu"],
    "keylogger": ["getLastKnownLocation", "requestLocationUpdates",
                  "onAccessibilityEvent", "dispatchKeyEvent"],
    "overlay_attack": ["TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT",
                       "addView", "TYPE_SYSTEM_OVERLAY"],
}

# APKiD result keys that indicate suspicious behaviour
_APKID_PACKER_KEYS = {
    "Bangcle/SecNeo", "APKProtect", "Qihoo", "Alibaba", "Baidu",
    "Tencent", "360", "Jiagu", "ijiami", "Medusah", "kiro",
}
_APKID_ANTIDEBUG_KEYS = {"anti_debug", "anti-vm", "anti_vm", "anti_disassembly"}

# Icon search order by DPI (highest first)
_ICON_DPI_ORDER = (
    "mipmap-xxxhdpi", "mipmap-xxhdpi", "mipmap-xhdpi", "mipmap-hdpi",
    "mipmap-mdpi", "drawable-xxxhdpi", "drawable-xxhdpi", "drawable-xhdpi",
    "drawable-hdpi", "drawable-mdpi", "drawable",  "mipmap",
)
_ICON_FILENAMES = ("ic_launcher.png", "ic_launcher_round.png", "icon.png")


# ===========================================================================
# DeepAnalysisService
# ===========================================================================

class DeepAnalysisService:
    """
    Synchronous deep static analysis.  All methods return plain dicts and
    never propagate exceptions — callers receive partial results on failure.
    """

    # -----------------------------------------------------------------------
    # 1. Androguard
    # -----------------------------------------------------------------------

    def analyze_with_androguard(self, apk_path: str) -> dict[str, Any]:
        """
        Full Androguard parse of an APK.

        Returns
        -------
        dict with keys:
            certificate_info    — list of cert dicts
            package_metadata    — package name, SDK, permissions, etc.
            code_features       — class names, strings, URLs, API freq map
            suspicious_patterns — dict[pattern_name, bool/list]
            errors              — list of non-fatal error messages
        """
        result: dict[str, Any] = {
            "certificate_info": [],
            "package_metadata": {},
            "code_features": {},
            "suspicious_patterns": {},
            "errors": [],
        }

        try:
            from androguard.misc import AnalyzeAPK  # noqa: PLC0415
            apk, dex_list, dx = AnalyzeAPK(apk_path)
        except Exception as exc:
            logger.warning("Androguard AnalyzeAPK failed: %s", exc)
            result["errors"].append(f"AnalyzeAPK: {exc}")
            # Return partial: certificate/metadata may still be extractable
            # if the failure is only in the DEX analysis object.
            return result

        # dx (Analysis object) can be None for minimal/stub APKs that have
        # no DEX payload.  Guard every consumer.
        if dx is None:
            logger.debug("Androguard returned None dx — APK has no DEX.")
            result["errors"].append("dx is None: APK contains no DEX classes")

        # ── Certificate info ─────────────────────────────────────────────────
        try:
            result["certificate_info"] = _extract_certificates(apk)
        except Exception as exc:
            logger.warning("Certificate extraction failed: %s", exc)
            result["errors"].append(f"certificates: {exc}")

        # ── Package metadata ─────────────────────────────────────────────────
        try:
            result["package_metadata"] = _extract_package_metadata(apk)
        except Exception as exc:
            logger.warning("Package metadata extraction failed: %s", exc)
            result["errors"].append(f"metadata: {exc}")

        # ── Code features (for ML clustering) ────────────────────────────────
        if dx is not None:
            try:
                result["code_features"] = _extract_code_features(dx)
            except Exception as exc:
                logger.warning("Code feature extraction failed: %s", exc)
                result["errors"].append(f"code_features: {exc}")
        else:
            result["code_features"] = {
                "class_names": [], "method_names": [], "string_constants": [],
                "urls": [], "ip_addresses": [], "api_call_freq": {},
            }

        # ── Suspicious patterns ───────────────────────────────────────────────
        try:
            result["suspicious_patterns"] = _detect_suspicious_patterns(dx, apk)
        except Exception as exc:
            logger.warning("Suspicious pattern detection failed: %s", exc)
            result["errors"].append(f"suspicious_patterns: {exc}")

        return result

    # -----------------------------------------------------------------------
    # 2. APKLeaks
    # -----------------------------------------------------------------------

    def run_apkleaks(self, apk_path: str) -> dict[str, Any]:
        """
        Run APKLeaks via subprocess and parse the structured JSON output.

        Returns
        -------
        dict with keys: urls, domains, emails, aws_keys, firebase_urls,
                        google_api_keys, ip_addresses, base64_strings,
                        severity_flags (list of HIGH/CRITICAL labels),
                        raw_findings (full APKLeaks output for debugging)
        """
        empty: dict[str, Any] = {
            "urls": [], "domains": [], "emails": [],
            "aws_keys": [], "firebase_urls": [], "google_api_keys": [],
            "ip_addresses": [], "base64_strings": [],
            "severity_flags": [], "raw_findings": [],
        }

        # Compute a stable temp filename based on file hash
        try:
            with open(apk_path, "rb") as f:
                file_hash = hashlib.sha256(f.read(65536)).hexdigest()[:16]
        except OSError:
            file_hash = "tmp"

        out_path = f"/tmp/{file_hash}_apkleaks.json"

        try:
            proc = subprocess.run(
                ["python", "-m", "apkleaks", "-f", apk_path, "-o", out_path, "--json"],
                capture_output=True,
                text=True,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            logger.warning("APKLeaks timed out for %s", apk_path)
            return empty
        except FileNotFoundError:
            # Fallback: try the direct apkleaks command
            try:
                proc = subprocess.run(
                    ["apkleaks", "-f", apk_path, "-o", out_path, "--json"],
                    capture_output=True, text=True, timeout=120,
                )
            except Exception as exc:
                logger.warning("APKLeaks not found: %s", exc)
                return empty
        except Exception as exc:
            logger.warning("APKLeaks subprocess error: %s", exc)
            return empty

        # Parse output JSON (written to file by APKLeaks)
        raw: dict[str, Any] = {}
        for src in (out_path, "/dev/stdout"):
            try:
                if os.path.isfile(src):
                    with open(src) as fh:
                        raw = json.load(fh)
                    break
            except Exception:
                pass

        # Also try parsing stdout directly (some versions output there)
        if not raw and proc.stdout:
            try:
                raw = json.loads(proc.stdout)
            except Exception:
                pass

        # Clean up temp file
        try:
            os.unlink(out_path)
        except OSError:
            pass

        if not raw:
            logger.debug("APKLeaks produced no JSON output for %s", apk_path)
            return empty

        return _parse_apkleaks_output(raw)

    # -----------------------------------------------------------------------
    # 3. APKiD
    # -----------------------------------------------------------------------

    def run_apkid(self, apk_path: str) -> dict[str, Any]:
        """
        Run APKiD via its Python API and map results to a clean structure.

        Returns
        -------
        dict:
            compiler           — str  (e.g. "d8", "dx", "dexlib2")
            packers            — list[str]
            obfuscators        — list[str]
            anti_analysis_tricks — list[str]
            is_suspicious      — bool (True if packer or anti-analysis found)
            raw                — full APKiD dict for debugging
        """
        out: dict[str, Any] = {
            "compiler": None,
            "packers": [],
            "obfuscators": [],
            "anti_analysis_tricks": [],
            "is_suspicious": False,
            "raw": {},
        }

        try:
            # APKiD 3.1.x: scan_file(path) → Dict[str, List[yara.Match]]
            # Keys are "{apk_path}" or "{apk_path}!{dex_entry}".
            # Each yara.Match has .rule (str) and .namespace (str).
            # Namespaces encode the category (compiler, packer, obfuscator, etc.)
            from apkid.apkid import Scanner, Options, RulesManager  # noqa: PLC0415

            rules_manager = RulesManager()
            rules = rules_manager.load()
            options = Options(
                timeout=60,
                verbose=False,
                json=False,   # raw yara.Match objects, not JSON strings
                typing="magic",
                entry_max_scan_size=0,
                scan_depth=2,
            )
            scanner = Scanner(rules, options)
            # scan_file() takes a plain string path
            results: dict = scanner.scan_file(apk_path)


            if not results:
                return out

            # scan_file() → Dict[str, List[yara.Match]]
            # Keys: "{apk_path}" or "{apk_path}!{dex_entry_name}"
            # Values: list of yara.Match with .rule (str) and .namespace (str)
            # Namespace encodes the category: "compiler", "packer",
            # "obfuscator", "anti_debug", "anti_vm", etc.
            # NOTE: "typing" namespace = file-format detectors (is_apk, is_dex,
            #       is_res, is_elf …) — these are NOT analysis findings, skip them.
            raw_serialisable: dict = {}
            for entry_key, match_list in results.items():
                if not isinstance(match_list, list):
                    continue
                for match in match_list:
                    rule_name: str = getattr(match, "rule", "") or ""
                    namespace: str = getattr(match, "namespace", "") or ""
                    ns_lower = namespace.lower()

                    # Skip file-type identification rules entirely
                    if "typing" in ns_lower or rule_name.startswith("is_"):
                        continue

                    # Collect for raw output (JSON-serialisable)
                    raw_serialisable.setdefault(str(entry_key), []).append(
                        {"rule": rule_name, "namespace": namespace}
                    )

                    # Route into output buckets by namespace (primary)
                    if "compiler" in ns_lower:
                        if out["compiler"] is None:
                            out["compiler"] = rule_name
                    elif any(k in ns_lower for k in ("packer", "protector")):
                        out["packers"].append(rule_name)
                    elif "obfuscat" in ns_lower:
                        out["obfuscators"].append(rule_name)
                    elif any(k in ns_lower for k in (
                        "anti_debug", "anti_vm", "anti-vm",
                        "anti_disassembly", "anti_analysis"
                    )):
                        out["anti_analysis_tricks"].append(rule_name)
                    else:
                        # Fallback: classify by rule name patterns
                        rl = rule_name.lower()
                        if any(p in rl for p in ("packer", "protect", "shield",
                                                   "jiagu", "bangcle", "apkprotect",
                                                   "qihoo", "secneo")):
                            out["packers"].append(rule_name)
                        elif any(p in rl for p in ("proguard", "dexguard",
                                                     "allatori", "obfuscat")):
                            out["obfuscators"].append(rule_name)
                        elif any(p in rl for p in ("anti_debug", "anti_vm",
                                                     "emulator", "checks_build",
                                                     "checks_geny", "checks_bst")):
                            out["anti_analysis_tricks"].append(rule_name)
                        elif rl.startswith(("d8", "dx", "dexlib")) and out["compiler"] is None:
                            # genuine compiler identifiers (not is_dex)
                            out["compiler"] = rule_name

            out["raw"] = raw_serialisable
            out["is_suspicious"] = bool(out["packers"] or out["anti_analysis_tricks"])

        except ImportError:
            logger.warning("APKiD not installed — skipping fingerprint step.")
        except Exception as exc:
            logger.warning("APKiD analysis failed: %s", exc)

        return out

    # -----------------------------------------------------------------------
    # 4. TLSH fuzzy hash
    # -----------------------------------------------------------------------

    def compute_tlsh_hash(self, apk_path: str) -> str | None:
        """
        Compute a TLSH fuzzy hash of the APK file.

        Returns the hex TLSH string, or None on failure.
        TLSH requires the input to be at least 50 bytes.
        """
        try:
            import tlsh  # noqa: PLC0415
            with open(apk_path, "rb") as f:
                data = f.read()
            if len(data) < 50:
                logger.debug("File too small for TLSH: %d bytes", len(data))
                return None
            h = tlsh.hash(data)
            return h if h != "TNULL" else None
        except ImportError:
            logger.warning("tlsh library not installed.")
            return None
        except Exception as exc:
            logger.warning("TLSH hash failed: %s", exc)
            return None

    # -----------------------------------------------------------------------
    # 5. Icon pHash
    # -----------------------------------------------------------------------

    def extract_icon_phash(self, apk_path: str) -> str | None:
        """
        Extract the highest-resolution app icon from the APK zip and compute
        a perceptual hash (imagehash.phash) for brand impersonation detection.

        Returns
        -------
        str | None
            Hex pHash string (e.g. "f8e8c8a0b0d0e0f0"), or None on failure.
        """
        try:
            import imagehash  # noqa: PLC0415
            from PIL import Image  # noqa: PLC0415
        except ImportError:
            logger.warning("imagehash / Pillow not installed.")
            return None

        icon_data: bytes | None = None

        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()

                # Strategy 1 — search by DPI preference and known filenames
                for dpi in _ICON_DPI_ORDER:
                    for fname in _ICON_FILENAMES:
                        candidates = [n for n in names if dpi in n and n.endswith(fname)]
                        if candidates:
                            # Pick the largest file in this DPI bucket
                            best = max(candidates, key=lambda n: zf.getinfo(n).file_size)
                            icon_data = zf.read(best)
                            break
                    if icon_data:
                        break

                # Strategy 2 — any PNG named ic_launcher (largest wins)
                if not icon_data:
                    png_candidates = [
                        n for n in names
                        if "ic_launcher" in n.lower() and n.lower().endswith(".png")
                    ]
                    if png_candidates:
                        best = max(png_candidates, key=lambda n: zf.getinfo(n).file_size)
                        icon_data = zf.read(best)

                # Strategy 3 — any PNG in res/ (largest wins)
                if not icon_data:
                    res_pngs = [
                        n for n in names
                        if n.startswith("res/") and n.lower().endswith(".png")
                    ]
                    if res_pngs:
                        best = max(res_pngs, key=lambda n: zf.getinfo(n).file_size)
                        icon_data = zf.read(best)

        except zipfile.BadZipFile:
            logger.warning("APK is not a valid zip: %s", apk_path)
            return None
        except Exception as exc:
            logger.warning("Icon extraction failed: %s", exc)
            return None

        if not icon_data:
            logger.debug("No icon found in %s", apk_path)
            return None

        try:
            img = Image.open(io.BytesIO(icon_data)).convert("RGBA")
            phash = imagehash.phash(img)
            return str(phash)
        except Exception as exc:
            logger.warning("pHash computation failed: %s", exc)
            return None

    # -----------------------------------------------------------------------
    # 6. Full pipeline
    # -----------------------------------------------------------------------

    def run_full_pipeline(self, apk_path: str, sha256: str) -> dict[str, Any]:
        """
        Run all analysis steps and return a merged result dict.

        Returns
        -------
        dict with keys:
            sha256, androguard, apkleaks, apkid,
            tlsh_hash, icon_phash,
            summary (flattened key facts for DB / risk scorer)
        """
        logger.info("[DeepAnalysis] Starting pipeline for %s", sha256[:12])

        # ── Androguard ────────────────────────────────────────────────────────
        logger.debug("[DeepAnalysis] Running Androguard…")
        androguard_result = self.analyze_with_androguard(apk_path)

        # ── APKLeaks ──────────────────────────────────────────────────────────
        logger.debug("[DeepAnalysis] Running APKLeaks…")
        apkleaks_result = self.run_apkleaks(apk_path)

        # ── APKiD ─────────────────────────────────────────────────────────────
        logger.debug("[DeepAnalysis] Running APKiD…")
        apkid_result = self.run_apkid(apk_path)

        # ── TLSH ──────────────────────────────────────────────────────────────
        logger.debug("[DeepAnalysis] Computing TLSH hash…")
        tlsh_hash = self.compute_tlsh_hash(apk_path)

        # ── Icon pHash ────────────────────────────────────────────────────────
        logger.debug("[DeepAnalysis] Extracting icon pHash…")
        icon_phash = self.extract_icon_phash(apk_path)

        # ── Flat summary (consumed by risk scorer and DB writer) ──────────────
        meta = androguard_result.get("package_metadata", {})
        certs = androguard_result.get("certificate_info", [])
        susp = androguard_result.get("suspicious_patterns", {})

        summary = {
            # Metadata
            "package_name":     meta.get("package_name"),
            "app_name":         meta.get("app_name"),
            "version_name":     meta.get("version_name"),
            "version_code":     meta.get("version_code"),
            "min_sdk":          meta.get("min_sdk"),
            "target_sdk":       meta.get("target_sdk"),
            "permissions":      meta.get("permissions", []),
            # Certificate
            "sha1":             certs[0]["sha1"] if certs else None,
            "md5":              meta.get("md5"),
            "cert_sha1":        certs[0]["sha1"] if certs else None,
            "cert_subject":     certs[0]["subject_dn"] if certs else None,
            "cert_self_signed": certs[0]["is_self_signed"] if certs else None,
            # Leaks
            "leaked_urls":      apkleaks_result.get("urls", []),
            "leaked_domains":   apkleaks_result.get("domains", []),
            "aws_keys_found":   bool(apkleaks_result.get("aws_keys")),
            "severity_flags":   apkleaks_result.get("severity_flags", []),
            # Fingerprinting
            "compiler":         apkid_result.get("compiler"),
            "packers":          apkid_result.get("packers", []),
            "obfuscators":      apkid_result.get("obfuscators", []),
            "is_obfuscated":    bool(apkid_result.get("packers") or apkid_result.get("obfuscators")),
            "anti_analysis":    apkid_result.get("anti_analysis_tricks", []),
            # Clustering
            "tlsh_hash":        tlsh_hash,
            "icon_phash":       icon_phash,
            # Risk signals
            "suspicious_patterns": susp,
            "has_accessibility_abuse": susp.get("accessibility_service", False),
            "has_overlay_attack":      susp.get("overlay_attack", False),
            "has_sms_abuse":           susp.get("sms_operations", False),
            "has_dynamic_loading":     susp.get("dynamic_code_loading", False),
            "has_reflection":          susp.get("reflection", False),
            "has_native_code":         susp.get("native_code", False),
        }

        logger.info(
            "[DeepAnalysis] Pipeline complete for %s — pkg=%s sdk=%s/%s certs=%d",
            sha256[:12],
            summary["package_name"] or "?",
            summary["min_sdk"],
            summary["target_sdk"],
            len(certs),
        )

        return {
            "sha256":     sha256,
            "androguard": androguard_result,
            "apkleaks":   apkleaks_result,
            "apkid":      apkid_result,
            "tlsh_hash":  tlsh_hash,
            "icon_phash": icon_phash,
            "summary":    summary,
        }


# ===========================================================================
# Module-level singleton
# ===========================================================================

_service_instance: DeepAnalysisService | None = None


def get_deep_analysis_service() -> DeepAnalysisService:
    global _service_instance
    if _service_instance is None:
        _service_instance = DeepAnalysisService()
    return _service_instance


# ===========================================================================
# Private helpers
# ===========================================================================

def _extract_certificates(apk) -> list[dict[str, Any]]:
    """Extract signing certificate details from an Androguard APK object."""
    certs_out: list[dict[str, Any]] = []
    try:
        certs = apk.get_certificates()
    except Exception:
        certs = []

    for cert in certs:
        entry: dict[str, Any] = {
            "sha1": None,
            "sha256": None,
            "subject_dn": None,
            "issuer_dn": None,
            "valid_from": None,
            "valid_to": None,
            "is_self_signed": False,
            "serial_number": None,
        }
        try:
            # Fingerprints — Androguard may return colon-separated ("aa:bb:cc")
            # or space-separated ("aa bb cc") depending on version.  Strip both
            # so we always store the compact 40-char / 64-char hex form.
            raw_sha1 = getattr(cert, "sha1_fingerprint", None)
            entry["sha1"] = _normalise_hex_fingerprint(raw_sha1, 40) if raw_sha1 else None
            raw_sha256 = getattr(cert, "sha256_fingerprint", None)
            entry["sha256"] = _normalise_hex_fingerprint(raw_sha256, 64) if raw_sha256 else None

            # Subject / Issuer — Androguard 3.x exposes these as asn1crypto objects
            subj = cert.subject
            issuer = cert.issuer
            entry["subject_dn"] = _dn_to_str(subj)
            entry["issuer_dn"] = _dn_to_str(issuer)
            entry["is_self_signed"] = (subj == issuer)

            # Validity
            try:
                entry["valid_from"] = str(cert.not_valid_before)
            except Exception:
                pass
            try:
                entry["valid_to"] = str(cert.not_valid_after)
            except Exception:
                pass

            # Serial
            try:
                entry["serial_number"] = str(cert.serial_number)
            except Exception:
                pass

        except Exception as exc:
            logger.debug("Certificate parse error: %s", exc)

        certs_out.append(entry)

    return certs_out


def _dn_to_str(dn) -> str | None:
    """Convert an asn1crypto / Androguard subject/issuer to a string."""
    if dn is None:
        return None
    try:
        # asn1crypto Name object
        return dn.human_friendly
    except AttributeError:
        pass
    try:
        return str(dn)
    except Exception:
        return None


def _extract_package_metadata(apk) -> dict[str, Any]:
    """Extract package-level metadata from an Androguard APK object."""
    meta: dict[str, Any] = {}

    meta["package_name"] = _safe_call(apk.get_package)
    meta["app_name"] = _safe_call(apk.get_app_name)
    meta["version_name"] = _safe_call(apk.get_androidversion_name)
    meta["version_code"] = _safe_int(apk.get_androidversion_code())
    meta["min_sdk"] = _safe_call(apk.get_min_sdk_version)
    meta["target_sdk"] = _safe_call(apk.get_target_sdk_version)
    meta["permissions"] = list(_safe_call(apk.get_permissions) or [])

    # Coarse file hashes (androguard attaches these to the APK object)
    _raw_sha1 = _safe_call(apk.get_sha1)
    meta["sha1"] = _normalise_hex_fingerprint(_raw_sha1, 40) if _raw_sha1 else None
    meta["md5"] = _safe_call(apk.get_md5)

    return meta


def _extract_code_features(dx) -> dict[str, Any]:
    """
    Extract code features from the Androguard Analysis object (dx).

    Returns
    -------
    dict:
        class_names      — sorted list (structural similarity)
        method_names     — top-500 sorted method names
        string_constants — strings longer than 8 chars
        urls             — URLs found in string constants
        ip_addresses     — IPs found in string constants
        api_call_freq    — {api_name: count}
    """
    features: dict[str, Any] = {
        "class_names": [],
        "method_names": [],
        "string_constants": [],
        "urls": [],
        "ip_addresses": [],
        "api_call_freq": {},
    }

    # Class names
    try:
        features["class_names"] = sorted(
            cls.name for cls in dx.get_classes()
        )
    except Exception as exc:
        logger.debug("class_names extraction failed: %s", exc)

    # Method names (top 500, sorted for reproducibility)
    try:
        all_methods = [
            f"{m.class_name}->{m.name}{m.descriptor}"
            for m in dx.get_methods()
        ]
        features["method_names"] = sorted(all_methods)[:500]
    except Exception as exc:
        logger.debug("method_names extraction failed: %s", exc)

    # String constants + URL/IP extraction
    urls: set[str] = set()
    ips: set[str] = set()
    strings_seen: list[str] = []

    try:
        for string_analysis in dx.get_strings():
            val: str = string_analysis.get_value()
            if len(val) > 8:
                strings_seen.append(val)
                urls.update(_RE_URL.findall(val))
                ips.update(_RE_IP.findall(val))
    except Exception as exc:
        logger.debug("string constant extraction failed: %s", exc)

    features["string_constants"] = strings_seen[:2000]   # cap for memory
    features["urls"] = sorted(urls)
    features["ip_addresses"] = sorted(ips)

    # API call frequency map
    api_freq: dict[str, int] = collections.Counter()
    try:
        for method_analysis in dx.get_methods():
            for _, call, _ in method_analysis.get_xref_to():
                api_name = f"{call.class_name}->{call.name}"
                api_freq[api_name] += 1
    except Exception as exc:
        logger.debug("API call frequency extraction failed: %s", exc)

    # Return top-200 most-called APIs to keep output manageable
    features["api_call_freq"] = dict(api_freq.most_common(200))

    return features


def _detect_suspicious_patterns(dx, apk) -> dict[str, Any]:
    """
    Scan for behavioural red-flags by inspecting class references and
    method calls in the Androguard Analysis object.

    Returns
    -------
    dict[str, bool | list]
        Keys map to pattern names; values are True/False or lists of
        matched evidence strings.
    """
    patterns: dict[str, Any] = {
        "reflection": False,
        "dynamic_code_loading": False,
        "native_code": False,
        "accessibility_service": False,
        "device_admin": False,
        "sms_operations": False,
        "overlay_attack": False,
        "keylogger": False,
    }

    # Guard against None dx (APK with no DEX payload)
    if dx is None:
        return patterns

    try:
        class_names_lower = {
            cls.name.replace(".", "/").lower()
            for cls in dx.get_classes()
        }
    except Exception:
        class_names_lower = set()

    # Check class presence
    for pattern, fragments in _SUSPICIOUS_CLASS_FRAGMENTS.items():
        for frag in fragments:
            if frag.lower() in class_names_lower:
                patterns[pattern] = True
                break

    # Check method calls
    try:
        for method_analysis in dx.get_methods():
            for _, called_method, _ in method_analysis.get_xref_to():
                called_name = called_method.name
                called_class = called_method.class_name.replace(".", "/")

                for pattern, frags in _SUSPICIOUS_METHOD_FRAGMENTS.items():
                    if patterns.get(pattern) is True:
                        continue  # already flagged
                    for frag in frags:
                        if frag in called_name or frag in called_class:
                            patterns[pattern] = True
                            break
    except Exception as exc:
        logger.debug("Suspicious method scan failed: %s", exc)

    # Keylogger: check for AccessibilityEvent or getLastKnownLocation
    if not patterns["keylogger"]:
        for frag in ("getLastKnownLocation", "AccessibilityEvent", "dispatchKeyEvent"):
            if any(frag in s for s in class_names_lower):
                patterns["keylogger"] = True
                break

    # Native code: check for .so files inside the APK
    if not patterns["native_code"]:
        try:
            with zipfile.ZipFile(apk.apk_path if hasattr(apk, "apk_path") else "", "r") as zf:
                if any(n.endswith(".so") for n in zf.namelist()):
                    patterns["native_code"] = True
        except Exception:
            pass

    return patterns


def _parse_apkleaks_output(raw: dict[str, Any]) -> dict[str, Any]:
    """
    Parse APKLeaks JSON output into the clean structured dict.

    APKLeaks outputs: {"findings": [{"name": "...", "matches": [...]}]}
    """
    urls: set[str] = set()
    domains: set[str] = set()
    emails: list[str] = []
    aws_keys: list[str] = []
    firebase_urls: list[str] = []
    google_api_keys: list[str] = []
    ip_addresses: list[str] = []
    base64_decoded: list[str] = []
    severity_flags: list[str] = []

    findings = raw.get("findings", raw.get("results", []))
    if isinstance(findings, dict):
        # Some APKLeaks versions return a dict keyed by rule name
        findings = [{"name": k, "matches": v} for k, v in findings.items()]

    for finding in findings:
        name: str = (finding.get("name") or "").lower()
        matches: list[str] = finding.get("matches", [])

        for match in matches:
            if not isinstance(match, str):
                continue
            match = match.strip()

            # Route by finding type
            if "url" in name or match.startswith(("http://", "https://")):
                urls.add(match)
                try:
                    dom = match.split("/")[2]
                    domains.add(dom)
                except IndexError:
                    pass

            elif "email" in name or _RE_EMAIL.match(match):
                emails.append(match)

            elif "aws" in name or "amazon" in name:
                aws_keys.append(match)
                severity_flags.append("HIGH:aws_key_found")

            elif "firebase" in name:
                firebase_urls.append(match)

            elif "google_api" in name or "google_cloud" in name:
                google_api_keys.append(match)
                severity_flags.append("MEDIUM:google_api_key_found")

            elif "ip" in name or _RE_IP.fullmatch(match):
                ip_addresses.append(match)

            elif "base64" in name:
                decoded = _try_decode_base64(match)
                if decoded:
                    base64_decoded.append(decoded)

            else:
                # Generic: try to classify by match content
                if _RE_URL.search(match):
                    urls.add(match)
                elif _RE_IP.search(match):
                    ip_addresses.append(match)

    if aws_keys:
        severity_flags.append(f"CRITICAL:{len(aws_keys)}_aws_keys")

    return {
        "urls":            sorted(urls),
        "domains":         sorted(domains),
        "emails":          list(set(emails)),
        "aws_keys":        aws_keys,
        "firebase_urls":   firebase_urls,
        "google_api_keys": google_api_keys,
        "ip_addresses":    list(set(ip_addresses)),
        "base64_strings":  base64_decoded,
        "severity_flags":  list(set(severity_flags)),
        "raw_findings":    findings,
    }


def _parse_apkid_categories(categories: dict, out: dict) -> None:
    """
    Map APKiD category dict to our clean output structure.

    APKiD categories include: "compiler", "packer", "obfuscator",
    "anti_debug", "anti_vm", "anti_disassembly", etc.
    """
    for category, matches in categories.items():
        cat_lower = category.lower()
        if not isinstance(matches, list):
            matches = [str(matches)]

        if "compiler" in cat_lower:
            out["compiler"] = matches[0] if matches else None

        elif "packer" in cat_lower or "protector" in cat_lower:
            out["packers"].extend(matches)

        elif "obfuscator" in cat_lower or "obfuscat" in cat_lower:
            out["obfuscators"].extend(matches)

        elif any(k in cat_lower for k in ("anti_debug", "anti_vm", "anti-vm",
                                           "anti_disassembly", "anti-analysis")):
            out["anti_analysis_tricks"].extend(matches)

        else:
            # Generic — add to obfuscators bucket if it looks suspicious
            if any(k.lower() in " ".join(matches).lower()
                   for k in _APKID_PACKER_KEYS):
                out["packers"].extend(matches)


def _try_decode_base64(s: str) -> str | None:
    """Attempt base64 decode; return string if it looks like a URL or IP."""
    try:
        # Pad if needed
        padded = s + "=" * (-len(s) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        if _RE_URL.search(decoded) or _RE_IP.search(decoded):
            return decoded.strip()
    except Exception:
        pass
    return None


def _normalise_hex_fingerprint(raw: str | None, expected_len: int) -> str | None:
    """
    Normalise a hex fingerprint returned by Androguard.

    Androguard versions differ in output format:
      - 3.x colon-separated: "49:b8:1c:5b:..."   (SHA1 = 59 chars)
      - 4.x space-separated: "49 b8 1c 5b ..."   (SHA1 = 59 chars)
      - compact:              "49b81c5b..."        (SHA1 = 40 chars)

    Strips all non-hex chars, lowercases, then truncates to ``expected_len``
    so it always fits the DB column (VARCHAR(40) for SHA1, VARCHAR(64) for SHA256).
    """
    if not raw:
        return None
    compact = "".join(c for c in raw.lower() if c in "0123456789abcdef")
    return compact[:expected_len] if compact else None


def _safe_call(fn) -> Any:
    """Call fn(), return None on any exception."""
    try:
        return fn()
    except Exception:
        return None


def _safe_int(val) -> int | None:
    """Coerce val to int, return None on failure."""
    try:
        return int(val) if val is not None else None
    except (ValueError, TypeError):
        return None
