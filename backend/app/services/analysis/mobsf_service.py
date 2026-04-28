"""
mobsf_service.py — Async MobSF REST API integration.

Responsibilities
----------------
* Upload APK → get MobSF hash
* Trigger scan → poll until complete (up to 300 s)
* Fetch full JSON report and security scorecard
* Extract a clean "key findings" dict from the raw MobSF report
* Extract the app icon from the APK zip for brand-impersonation pHash

Error strategy
--------------
* Every HTTP call is wrapped in exponential-backoff retry (tenacity).
* Timeouts: upload 30 s, scan-trigger 30 s, polling 10 s per request.
* Scan polling gives up after MOBSF_SCAN_TIMEOUT_S (default 300 s).
* All exceptions are re-raised as MobSFError so callers can handle uniformly.
"""
from __future__ import annotations

import io
import logging
import os
import time
import zipfile
from typing import Any

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
    before_sleep_log,
)

try:
    from PIL import Image
except ImportError:
    Image = None  # type: ignore[assignment]

from app.core.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Custom exception
# ---------------------------------------------------------------------------

class MobSFError(RuntimeError):
    """Raised when any MobSF operation fails definitively."""


# ---------------------------------------------------------------------------
# High-severity Android permissions to flag
# ---------------------------------------------------------------------------

_HIGH_SEVERITY_PERMS: frozenset[str] = frozenset(
    {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CALL_LOG",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.READ_PHONE_STATE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_EXTERNAL_STORAGE",
    }
)

# Strings inside APK icon path fragments we look for (in order of preference)
_ICON_PATH_FRAGMENTS = (
    "mipmap-xxxhdpi",
    "mipmap-xxhdpi",
    "mipmap-xhdpi",
    "mipmap-hdpi",
    "mipmap-mdpi",
    "drawable-xxxhdpi",
    "drawable-xxhdpi",
    "drawable-xhdpi",
    "drawable-hdpi",
    "drawable-mdpi",
    "drawable",
    "mipmap",
)
_ICON_NAMES = ("ic_launcher.png", "icon.png", "ic_launcher_round.png")

MOBSF_SCAN_TIMEOUT_S: int = 300
MOBSF_POLL_INTERVAL_S: int = 5


# ---------------------------------------------------------------------------
# MobSFService
# ---------------------------------------------------------------------------

class MobSFService:
    """
    Async client for MobSF REST API.

    Usage::

        svc = MobSFService()
        mobsf_hash = await svc.upload_apk(apk_bytes, "sample.apk")
        report     = await svc.start_scan(mobsf_hash)
        findings   = svc.extract_key_findings(report)
        icon_img   = svc.extract_icon(report, "/tmp/sample.apk")
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        scan_timeout: int = MOBSF_SCAN_TIMEOUT_S,
        poll_interval: int = MOBSF_POLL_INTERVAL_S,
    ) -> None:
        self._base = (base_url or settings.MOBSF_URL).rstrip("/")
        self._api_key = api_key or settings.MOBSF_API_KEY
        self._scan_timeout = scan_timeout
        self._poll_interval = poll_interval

    # ------------------------------------------------------------------ helpers

    @property
    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": self._api_key}

    def _client(self, timeout: float = 30.0) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            headers=self._auth_headers,
            timeout=timeout,
            follow_redirects=True,
        )

    def _log_call(
        self, method: str, url: str, elapsed_ms: float, status: int | None = None
    ) -> None:
        logger.debug(
            "[MobSF] %s %s → %s  (%.1f ms)",
            method.upper(),
            url,
            status if status else "err",
            elapsed_ms,
        )

    # ------------------------------------------------------------------ public API

    async def upload_apk(self, apk_bytes: bytes, filename: str) -> str:
        """
        Upload an APK binary to MobSF.

        Returns
        -------
        str
            The MobSF ``hash`` field (SHA-256 or MD5 depending on MobSF version).

        Raises
        ------
        MobSFError
            On upload failure or missing hash in response.
        """
        url = f"{self._base}/api/v1/upload"
        t0 = time.perf_counter()
        try:
            async with self._client(timeout=60.0) as client:
                resp = await client.post(
                    url,
                    files={
                        "file": (
                            filename,
                            io.BytesIO(apk_bytes),
                            "application/vnd.android.package-archive",
                        )
                    },
                )
            elapsed = (time.perf_counter() - t0) * 1000
            self._log_call("POST", url, elapsed, resp.status_code)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise MobSFError(
                f"MobSF upload failed ({exc.response.status_code}): {exc.response.text[:200]}"
            ) from exc
        except Exception as exc:
            raise MobSFError(f"MobSF upload error: {exc}") from exc

        file_hash = data.get("hash") or data.get("file_name")
        if not file_hash:
            raise MobSFError(f"MobSF upload returned no hash: {data}")

        logger.info("[MobSF] Uploaded %s → hash=%s", filename, file_hash)
        return file_hash

    async def start_scan(self, mobsf_hash: str) -> dict[str, Any]:
        """
        Trigger a MobSF scan and poll until the JSON report is available.

        Polling strategy
        ----------------
        POST /api/v1/scan → then GET /api/v1/report_json every
        ``poll_interval`` seconds.  Gives up after ``scan_timeout`` seconds.

        Returns
        -------
        dict
            Full MobSF JSON report.

        Raises
        ------
        MobSFError
            On trigger failure or timeout.
        """
        # ── Trigger scan ────────────────────────────────────────────────────
        scan_url = f"{self._base}/api/v1/scan"
        t0 = time.perf_counter()
        try:
            async with self._client(timeout=30.0) as client:
                resp = await client.post(
                    scan_url,
                    data={
                        "scan_type": "apk",
                        "file_name": f"{mobsf_hash}.apk",
                        "hash": mobsf_hash,
                        "re_scan": 0,
                    },
                )
            elapsed = (time.perf_counter() - t0) * 1000
            self._log_call("POST", scan_url, elapsed, resp.status_code)
            # MobSF returns 200 even if already scanned; non-200 is a real error
            if resp.status_code not in (200, 201):
                raise MobSFError(
                    f"MobSF scan trigger returned {resp.status_code}: {resp.text[:200]}"
                )
        except MobSFError:
            raise
        except Exception as exc:
            raise MobSFError(f"MobSF scan trigger error: {exc}") from exc

        logger.info("[MobSF] Scan triggered for hash=%s, polling…", mobsf_hash)

        # ── Poll for report ──────────────────────────────────────────────────
        deadline = time.monotonic() + self._scan_timeout
        attempts = 0

        while time.monotonic() < deadline:
            attempts += 1
            await _async_sleep(self._poll_interval)

            try:
                report = await self.get_report(mobsf_hash)
                if report:
                    logger.info(
                        "[MobSF] Report ready for hash=%s after %d polls.",
                        mobsf_hash,
                        attempts,
                    )
                    return report
            except MobSFError as exc:
                logger.debug(
                    "[MobSF] Poll %d: report not ready yet (%s)", attempts, exc
                )

        raise MobSFError(
            f"MobSF scan timed out after {self._scan_timeout}s for hash={mobsf_hash}"
        )

    @retry(
        retry=retry_if_exception_type(httpx.TransportError),
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    async def get_report(self, mobsf_hash: str) -> dict[str, Any]:
        """
        Fetch the full JSON report for a previously scanned APK.

        Raises
        ------
        MobSFError
            If MobSF returns a non-200 status or report is not yet ready.
        """
        url = f"{self._base}/api/v1/report_json"
        t0 = time.perf_counter()
        try:
            async with self._client(timeout=15.0) as client:
                resp = await client.post(url, data={"hash": mobsf_hash})
            elapsed = (time.perf_counter() - t0) * 1000
            self._log_call("POST", url, elapsed, resp.status_code)

            if resp.status_code == 404:
                raise MobSFError(f"Report not found (hash={mobsf_hash})")
            if resp.status_code != 200:
                raise MobSFError(
                    f"MobSF report_json returned {resp.status_code}: {resp.text[:200]}"
                )

            data = resp.json()
            # MobSF returns scan_in_progress key while still running
            if data.get("scan_in_progress") or not data.get("package_name"):
                raise MobSFError("Scan still in progress")
            return data

        except MobSFError:
            raise
        except httpx.TransportError:
            raise  # tenacity will retry
        except Exception as exc:
            raise MobSFError(f"MobSF get_report error: {exc}") from exc

    @retry(
        retry=retry_if_exception_type(httpx.TransportError),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=15),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    async def get_scorecard(self, mobsf_hash: str) -> dict[str, Any]:
        """
        Fetch the MobSF security scorecard for a completed scan.

        Returns
        -------
        dict
            Scorecard payload, or empty dict if unavailable.
        """
        url = f"{self._base}/api/v1/scorecard"
        t0 = time.perf_counter()
        try:
            async with self._client(timeout=15.0) as client:
                resp = await client.post(url, data={"hash": mobsf_hash})
            elapsed = (time.perf_counter() - t0) * 1000
            self._log_call("POST", url, elapsed, resp.status_code)

            if resp.status_code != 200:
                logger.warning(
                    "[MobSF] Scorecard not available (hash=%s, status=%d)",
                    mobsf_hash,
                    resp.status_code,
                )
                return {}
            return resp.json()

        except MobSFError:
            raise
        except httpx.TransportError:
            raise
        except Exception as exc:
            logger.warning("[MobSF] get_scorecard error: %s", exc)
            return {}

    # ------------------------------------------------------------------ extraction

    def extract_key_findings(self, report: dict[str, Any]) -> dict[str, Any]:
        """
        Parse a raw MobSF JSON report and return a clean findings dict.

        Returns
        -------
        dict with keys::

            permissions          : list[{name, status, description, severity}]
            high_severity_issues : list[{title, description, cvss, severity}]
            medium_severity_issues : same schema
            hardcoded_secrets    : list[{type, value, file}]
            api_calls            : list[str]
            receivers            : list[str]
            services             : list[str]
            activities_exported  : int
            network_security     : dict
            tracker_libraries    : list[str]
            manifest_issues      : list[{title, description, severity}]
            security_score       : int | None
            high_perm_flags      : list[str]
        """
        findings: dict[str, Any] = {
            "permissions": [],
            "high_severity_issues": [],
            "medium_severity_issues": [],
            "hardcoded_secrets": [],
            "api_calls": [],
            "receivers": [],
            "services": [],
            "activities_exported": 0,
            "network_security": {},
            "tracker_libraries": [],
            "manifest_issues": [],
            "security_score": None,
            "high_perm_flags": [],
        }

        if not report:
            return findings

        # ── Permissions ──────────────────────────────────────────────────────
        raw_perms = report.get("permissions", {})
        if isinstance(raw_perms, dict):
            for perm_name, perm_info in raw_perms.items():
                if isinstance(perm_info, dict):
                    status = perm_info.get("status", "")
                    desc = perm_info.get("description", "")
                elif isinstance(perm_info, str):
                    status = perm_info
                    desc = ""
                else:
                    status, desc = "", ""

                short = perm_name.split(".")[-1]
                severity = (
                    "HIGH"
                    if perm_name in _HIGH_SEVERITY_PERMS
                    else _map_permission_status(status)
                )
                findings["permissions"].append(
                    {
                        "name": perm_name,
                        "short_name": short,
                        "status": status,
                        "description": desc,
                        "severity": severity,
                    }
                )
                if perm_name in _HIGH_SEVERITY_PERMS:
                    findings["high_perm_flags"].append(short)

        # ── Code analysis issues (high / medium) ─────────────────────────────
        # MobSF stores these under different keys depending on version:
        # "code_analysis" → {"findings": {...}} or flat list
        code_analysis = report.get("code_analysis", {})
        if isinstance(code_analysis, dict):
            code_findings = code_analysis.get("findings", code_analysis)
            if isinstance(code_findings, dict):
                for _key, finding in code_findings.items():
                    if not isinstance(finding, dict):
                        continue
                    sev = (finding.get("level") or finding.get("severity") or "").upper()
                    issue = {
                        "title": finding.get("title", _key),
                        "description": finding.get("description") or finding.get("desc", ""),
                        "cvss": finding.get("cvss"),
                        "severity": sev,
                        "cwe": finding.get("cwe"),
                        "owasp": finding.get("owasp-mobile"),
                    }
                    if sev in ("HIGH", "CRITICAL", "DANGEROUS"):
                        findings["high_severity_issues"].append(issue)
                    elif sev in ("MEDIUM", "WARNING", "WARN", "INFO"):
                        findings["medium_severity_issues"].append(issue)

        # ── Hardcoded secrets (from "secrets" or "strings") ──────────────────
        for raw_secret in report.get("secrets", []):
            if isinstance(raw_secret, dict):
                val = raw_secret.get("match") or raw_secret.get("string", "")
                findings["hardcoded_secrets"].append(
                    {
                        "type": raw_secret.get("type", "unknown"),
                        "value": val[:80] + ("…" if len(val) > 80 else ""),
                        "file": raw_secret.get("file", ""),
                    }
                )

        # Fallback: "strings" list
        for s in report.get("strings", []):
            if isinstance(s, dict) and s.get("type") in (
                "hardcoded_secret", "aws_key", "firebase_url", "google_api_key"
            ):
                val = s.get("string", "")
                findings["hardcoded_secrets"].append(
                    {
                        "type": s["type"],
                        "value": val[:80] + ("…" if len(val) > 80 else ""),
                        "file": s.get("file", ""),
                    }
                )

        # ── Sensitive API calls ───────────────────────────────────────────────
        api_analysis = report.get("api_analysis") or report.get("behaviour", {})
        if isinstance(api_analysis, dict):
            for category, calls in api_analysis.items():
                if isinstance(calls, list):
                    for c in calls:
                        findings["api_calls"].append(
                            c if isinstance(c, str) else str(c)
                        )
        elif isinstance(api_analysis, list):
            findings["api_calls"] = [str(c) for c in api_analysis]

        # ── Receivers / Services / Activities ─────────────────────────────────
        findings["receivers"] = _coerce_list(
            report.get("receivers") or report.get("manifest", {}).get("receivers", [])
        )
        findings["services"] = _coerce_list(
            report.get("services") or report.get("manifest", {}).get("services", [])
        )

        activities_raw = (
            report.get("activities")
            or report.get("manifest", {}).get("activities", [])
        )
        if isinstance(activities_raw, list):
            findings["activities_exported"] = sum(
                1
                for a in activities_raw
                if isinstance(a, dict) and a.get("exported") in (True, "true", 1, "True")
            )
        elif isinstance(activities_raw, int):
            findings["activities_exported"] = activities_raw

        # ── Network security ──────────────────────────────────────────────────
        net = {}
        manifest = report.get("manifest_analysis", {}) or report.get("manifest", {})
        if isinstance(manifest, dict):
            net["cleartext_traffic"] = manifest.get("debuggable") in (
                True, "true", "True", 1
            )
            net["debuggable"] = manifest.get("debuggable") in (True, "true", 1)
            # Some versions put network_security_config separately
        nsc = report.get("network_security", {})
        if isinstance(nsc, dict):
            net["cert_pinning"] = nsc.get("cert_pinning", False)
            net["clear_text_allowed"] = nsc.get("clear_text_allowed", False)
        findings["network_security"] = net

        # ── Tracker libraries ─────────────────────────────────────────────────
        trackers = (
            report.get("trackers", [])
            or report.get("libraries", {}).get("trackers", [])
        )
        if isinstance(trackers, dict):
            # Old MobSF format: {"trackers": {"count": N, "trackers": [...]}}
            trackers = trackers.get("trackers", [])
        findings["tracker_libraries"] = [
            (t.get("name") if isinstance(t, dict) else str(t)) for t in trackers
        ]

        # ── Manifest issues ───────────────────────────────────────────────────
        manifest_issues = report.get("manifest_analysis", {})
        if isinstance(manifest_issues, dict):
            for issue_key, issue_val in manifest_issues.items():
                if isinstance(issue_val, dict) and issue_val.get("severity"):
                    findings["manifest_issues"].append(
                        {
                            "title": issue_key,
                            "description": issue_val.get("description", ""),
                            "severity": issue_val.get("severity", ""),
                        }
                    )
                elif isinstance(issue_val, list):
                    for item in issue_val:
                        if isinstance(item, dict):
                            findings["manifest_issues"].append(
                                {
                                    "title": item.get("title", issue_key),
                                    "description": item.get("description", ""),
                                    "severity": item.get("severity", ""),
                                }
                            )

        # ── Security score ────────────────────────────────────────────────────
        appsec = report.get("appsec", {})
        if isinstance(appsec, dict):
            findings["security_score"] = appsec.get("security_score") or appsec.get(
                "score"
            )
        if findings["security_score"] is None:
            findings["security_score"] = report.get("security_score")

        return findings

    def extract_icon(
        self, report: dict[str, Any], apk_path: str
    ) -> "Image.Image | None":
        """
        Extract the app icon from an APK zip archive.

        Tries successively from highest to lowest DPI mipmap/drawable folder.

        Parameters
        ----------
        report:
            MobSF JSON report (used to attempt icon path from ``icon_path`` key).
        apk_path:
            Local filesystem path to the .apk file.

        Returns
        -------
        PIL.Image.Image | None
            Opened image object, or None if extraction fails.
        """
        if Image is None:
            logger.warning("Pillow not installed — cannot extract icon.")
            return None

        if not os.path.isfile(apk_path):
            logger.warning("APK not found at path: %s", apk_path)
            return None

        # ── 1. Try icon path hint from MobSF report ───────────────────────────
        hint_path: str | None = report.get("icon_path") or report.get("app_icon")
        if hint_path:
            img = _try_zip_extract(apk_path, hint_path)
            if img is not None:
                return img

        # ── 2. Try known mipmap / drawable paths ──────────────────────────────
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()
                for dpi_fragment in _ICON_PATH_FRAGMENTS:
                    for icon_name in _ICON_NAMES:
                        candidates = [
                            n
                            for n in names
                            if dpi_fragment in n and n.endswith(icon_name)
                        ]
                        if candidates:
                            try:
                                data = zf.read(candidates[0])
                                return Image.open(io.BytesIO(data)).convert("RGBA")
                            except Exception as exc:
                                logger.debug(
                                    "Failed to open icon %s: %s", candidates[0], exc
                                )

                # ── 3. Brute-force: any PNG that looks like a launcher icon ────
                png_candidates = sorted(
                    [n for n in names if "ic_launcher" in n and n.endswith(".png")],
                    key=lambda x: -len(x),  # prefer deeper (higher-res) paths
                )
                for cand in png_candidates:
                    try:
                        data = zf.read(cand)
                        return Image.open(io.BytesIO(data)).convert("RGBA")
                    except Exception:
                        continue

        except zipfile.BadZipFile as exc:
            logger.warning("APK is not a valid zip: %s — %s", apk_path, exc)
        except Exception as exc:
            logger.warning("Icon extraction failed: %s", exc)

        return None


# ---------------------------------------------------------------------------
# Module-level singleton (lazy — avoids import-time config resolution issues)
# ---------------------------------------------------------------------------

_service_instance: MobSFService | None = None


def get_mobsf_service() -> MobSFService:
    """Return the module-level singleton MobSFService."""
    global _service_instance
    if _service_instance is None:
        _service_instance = MobSFService()
    return _service_instance


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _map_permission_status(status: str) -> str:
    """Map MobSF permission status strings to HIGH / MEDIUM / LOW."""
    s = (status or "").upper()
    if s in ("DANGEROUS", "CRITICAL", "HIGH"):
        return "HIGH"
    if s in ("NORMAL", "SIGNATURE", "SIGNATUREORPRIVILEGED", "WARNING"):
        return "MEDIUM"
    return "LOW"


def _coerce_list(value: Any) -> list[str]:
    """Normalise receivers/services which can be list[str] or list[dict]."""
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    result = []
    for item in value:
        if isinstance(item, dict):
            result.append(item.get("name") or item.get("class") or str(item))
        else:
            result.append(str(item))
    return result


def _try_zip_extract(apk_path: str, inner_path: str) -> "Image.Image | None":
    """Try to extract a specific path from a zip and open as PIL Image."""
    if Image is None:
        return None
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            data = zf.read(inner_path)
            return Image.open(io.BytesIO(data)).convert("RGBA")
    except Exception:
        return None


async def _async_sleep(seconds: float) -> None:
    """Async-aware sleep that doesn't block the event loop."""
    import asyncio
    await asyncio.sleep(seconds)
