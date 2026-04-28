"""
yara_service.py — YARA-based fraud kit detection engine.

Architecture
------------
YARAService compiles all .yar files from the configured rules directory
at initialization, then scans APK files at two levels:

  1. Raw APK bytes  — catches packed/encrypted payloads and DEX strings
  2. Extracted DEX  — scans the unzipped classes*.dex files for finer-grained
                      string matching when smali is not pre-extracted

Results are deduplicated by rule name across both scan passes and returned
as a list of dicts ready for JSON serialization.

Scanning is performed in a ThreadPoolExecutor with a hard 60-second timeout
to prevent runaway YARA on pathological inputs.

Hot-reload
----------
Call reload_rules() to recompile all .yar files without restarting the
process (useful during rule development or when new rules are deployed).
"""
from __future__ import annotations

import logging
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from pathlib import Path
from typing import Any

import yara

from app.core.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Type alias
# ---------------------------------------------------------------------------
ScanResult = dict[str, Any]
# e.g. {"rule_name": "Drinik_Indian_Banking_Trojan",
#        "description": "...",
#        "severity": "CRITICAL",
#        "targeted_brands": "SBI, HDFC",
#        "matched_strings_count": 7,
#        "matched_tags": []}

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
_SCAN_TIMEOUT_SECONDS = 60      # hard wall-clock limit per scan call
_MAX_MATCH_SIZE       = 1024    # truncate huge matched string data
_YARA_SCAN_TIMEOUT_MS = 55_000  # yara's own per-rule timeout (ms)


class YARAService:
    """
    Thread-safe YARA scanning service.

    Usage::

        svc = YARAService()          # compiles rules on init
        hits = svc.scan_apk("/tmp/sample.apk")
        # returns list of ScanResult dicts

    Attributes
    ----------
    rules_dir : Path
        Directory containing .yar / .yara files.
    _compiled : yara.Rules
        Compiled ruleset (protected by _lock).
    _lock : threading.RLock
        Guards rule reloads while scans are in flight.
    """

    def __init__(self, rules_dir: str | Path | None = None) -> None:
        self.rules_dir = Path(
            rules_dir or getattr(settings, "YARA_RULES_DIR", "data/yara_rules")
        )
        self._lock = threading.RLock()
        self._compiled: yara.Rules | None = None
        self._compile_rules()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_apk(self, apk_path: str | Path) -> list[ScanResult]:
        """
        Scan an APK file with the compiled YARA ruleset.

        Performs two passes:
          1. Raw APK bytes
          2. Each classes*.dex extracted from the ZIP

        Parameters
        ----------
        apk_path : str | Path
            Absolute path to the APK on disk.

        Returns
        -------
        list[ScanResult]
            Deduplicated hits, sorted by severity.
        """
        apk_path = Path(apk_path)
        if not apk_path.exists():
            logger.error("YARA scan: file not found: %s", apk_path)
            return []

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self._scan_with_timeout, apk_path)
            try:
                results = future.result(timeout=_SCAN_TIMEOUT_SECONDS)
            except FuturesTimeout:
                logger.warning(
                    "YARA scan timed out after %ds for %s", _SCAN_TIMEOUT_SECONDS, apk_path
                )
                results = []
            except Exception as exc:
                logger.exception("YARA scan failed for %s: %s", apk_path, exc)
                results = []

        return results

    def reload_rules(self) -> None:
        """
        Hot-reload: recompile all .yar files without restarting the process.
        Existing scans will finish under the old ruleset; new scans after
        reload() returns will use the recompiled rules.
        """
        logger.info("YARAService: reloading rules from %s", self.rules_dir)
        self._compile_rules()
        logger.info("YARAService: rules reloaded successfully.")

    @property
    def rule_count(self) -> int:
        """Number of rules currently compiled (approximate — counts namespaces)."""
        with self._lock:
            if self._compiled is None:
                return 0
            # yara.Rules has no len(); count via a dummy match on empty bytes
            try:
                hits = self._compiled.match(data=b"")
                _ = hits  # may be empty, that's fine
            except Exception:
                pass
            # Return file count as a proxy
            return len(list(self.rules_dir.glob("**/*.yar"))) + \
                   len(list(self.rules_dir.glob("**/*.yara")))

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _compile_rules(self) -> None:
        """Compile all .yar/.yara files found under rules_dir."""
        yar_files = list(self.rules_dir.glob("**/*.yar")) + \
                    list(self.rules_dir.glob("**/*.yara"))

        if not yar_files:
            logger.warning(
                "YARAService: no .yar files found in %s — scanning disabled.", self.rules_dir
            )
            with self._lock:
                self._compiled = None
            return

        # Build namespace map: {relative_stem: absolute_path_str}
        namespace_map: dict[str, str] = {
            f.stem: str(f) for f in yar_files
        }

        try:
            compiled = yara.compile(filepaths=namespace_map)
            with self._lock:
                self._compiled = compiled
            logger.info(
                "YARAService: compiled %d rule file(s) from %s",
                len(yar_files), self.rules_dir,
            )
        except yara.SyntaxError as exc:
            logger.error("YARAService: YARA syntax error during compile: %s", exc)
            # Keep old ruleset if available
        except Exception as exc:
            logger.exception("YARAService: unexpected compile error: %s", exc)

    def _scan_with_timeout(self, apk_path: Path) -> list[ScanResult]:
        """
        Internal scan — runs inside a thread pool so the caller can apply
        a wall-clock timeout via Future.result(timeout=…).
        """
        with self._lock:
            compiled = self._compiled

        if compiled is None:
            logger.debug("YARAService: no compiled rules — skipping scan.")
            return []

        all_hits: dict[str, ScanResult] = {}  # keyed by rule_name for dedup

        # ── Pass 1: Raw APK bytes ─────────────────────────────────────
        try:
            matches = compiled.match(str(apk_path), timeout=_YARA_SCAN_TIMEOUT_MS)
            for m in matches:
                result = self._match_to_dict(m)
                all_hits[result["rule_name"]] = result
        except yara.TimeoutError:
            logger.warning("YARA raw-APK pass timed out for %s", apk_path)
        except Exception as exc:
            logger.warning("YARA raw-APK pass error for %s: %s", apk_path, exc)

        # ── Pass 2: Extracted DEX files ───────────────────────────────
        try:
            dex_data = self._extract_dex_bytes(apk_path)
            for dex_name, dex_bytes in dex_data:
                try:
                    matches = compiled.match(data=dex_bytes, timeout=_YARA_SCAN_TIMEOUT_MS)
                    for m in matches:
                        result = self._match_to_dict(m)
                        rule_name = result["rule_name"]
                        if rule_name not in all_hits:
                            result["source"] = dex_name
                            all_hits[rule_name] = result
                        else:
                            # Merge string counts from both passes
                            existing = all_hits[rule_name]
                            existing["matched_strings_count"] = max(
                                existing["matched_strings_count"],
                                result["matched_strings_count"],
                            )
                except yara.TimeoutError:
                    logger.warning("YARA DEX pass timed out on %s in %s", dex_name, apk_path)
                except Exception as exc:
                    logger.debug("YARA DEX pass error on %s: %s", dex_name, exc)
        except Exception as exc:
            logger.warning("YARA DEX extraction failed for %s: %s", apk_path, exc)

        results = list(all_hits.values())

        # Sort: CRITICAL first, then HIGH, then MEDIUM, then others
        _order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        results.sort(key=lambda r: _order.get(r.get("severity", "LOW"), 99))

        logger.info(
            "YARA scan complete for %s — %d rule(s) matched.",
            apk_path.name, len(results)
        )
        return results

    @staticmethod
    def _extract_dex_bytes(apk_path: Path) -> list[tuple[str, bytes]]:
        """
        Unzip the APK and return (name, bytes) for every classes*.dex entry.
        Silently ignores non-ZIP files (e.g., test stubs).
        """
        dex_files: list[tuple[str, bytes]] = []
        try:
            with zipfile.ZipFile(str(apk_path), "r") as zf:
                for name in zf.namelist():
                    if name.startswith("classes") and name.endswith(".dex"):
                        try:
                            data = zf.read(name)
                            dex_files.append((name, data))
                        except Exception as exc:
                            logger.debug("Could not read %s from APK: %s", name, exc)
        except zipfile.BadZipFile:
            logger.debug("APK is not a valid ZIP (or is encrypted): %s", apk_path)
        return dex_files

    @staticmethod
    def _match_to_dict(match: yara.Match) -> ScanResult:
        """
        Convert a yara.Match object to a plain, JSON-serializable dict.

        yara.Match attributes:
          rule     : str   — rule name
          namespace: str   — file stem
          meta     : dict  — from rule meta block
          tags     : list  — from rule tags block
          strings  : list  — [(offset, identifier, data), …]
        """
        meta: dict[str, Any] = match.meta or {}

        # Count unique identifier hits (not raw offset occurrences)
        unique_identifiers: set[str] = set()
        for string_data in match.strings:
            # In YARA 4.x: StringMatch objects with identifier attribute
            try:
                unique_identifiers.add(string_data.identifier)
            except AttributeError:
                # Fallback for older tuple format (offset, name, data)
                if isinstance(string_data, tuple) and len(string_data) >= 2:
                    unique_identifiers.add(str(string_data[1]))

        return {
            "rule_name":             match.rule,
            "namespace":             match.namespace,
            "description":           meta.get("description", ""),
            "severity":              meta.get("severity", "MEDIUM"),
            "targeted_brands":       meta.get("targeted_brands", ""),
            "author":                meta.get("author", ""),
            "reference":             meta.get("reference", ""),
            "matched_strings_count": len(unique_identifiers),
            "matched_identifiers":   sorted(unique_identifiers),
            "tags":                  list(match.tags),
            "source":                "raw_apk",   # overridden for DEX-only hits
        }


# ---------------------------------------------------------------------------
# Module-level singleton (imported by Celery tasks and FastAPI startup)
# ---------------------------------------------------------------------------

_yara_service_instance: YARAService | None = None
_instance_lock = threading.Lock()


def get_yara_service() -> YARAService:
    """
    Return the module-level YARAService singleton, creating it on first call.

    Using a singleton avoids recompiling YARA rules on every task invocation
    (compilation is slow for large rulesets).  The compiled rules object is
    thread-safe for concurrent scanning.
    """
    global _yara_service_instance
    if _yara_service_instance is None:
        with _instance_lock:
            if _yara_service_instance is None:
                _yara_service_instance = YARAService()
    return _yara_service_instance
