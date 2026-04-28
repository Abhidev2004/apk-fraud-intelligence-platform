"""
brand_detection_service.py — Brand impersonation detection for Indian financial apps.

Architecture
------------
On startup the service loads the golden-master registry from PostgreSQL into
an in-memory dict keyed by package_name.  This avoids a DB round-trip on
every APK upload and keeps latency under 1 ms for the hot path.

The dict is refreshed via refresh_cache() — call it after any golden-master
write, or on a periodic timer.

Three detection methods, run in run_full_brand_check():

  1. Package-name impersonation
     a. Exact match          → legitimate (confidence 1.0)
     b. Fuzzy match (SequenceMatcher ratio > 0.85) → typosquat
     c. Homoglyph detection  → character-substitution attack
     d. Keyword match        → brand keyword in package but not in golden master

  2. Icon pHash similarity
     Hamming distance between 64-bit pHash values.
     < 10  → highly similar (≥ 0.9 confidence)
     10-20 → suspicious   (0.6-0.9 confidence)

  3. App-name fuzzy matching
     SequenceMatcher against known display names.

The highest-confidence hit across all three checks is returned together
with supporting evidence.
"""
from __future__ import annotations

import logging
import re
import unicodedata
from difflib import SequenceMatcher
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Golden-master seed data (real Play Store package names — public information)
# ---------------------------------------------------------------------------
GOLDEN_MASTER_SEED: list[dict[str, str]] = [
    # ── State Bank of India ───────────────────────────────────────────────
    {
        "brand_name":    "SBI YONO",
        "package_name":  "com.sbi.lotusintouch",
        "display_name":  "YONO SBI: Banking & Lifestyle",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.sbi.lotusintouch",
    },
    {
        "brand_name":    "SBI YONO Lite",
        "package_name":  "com.sbi.SBIFreedomPlus",
        "display_name":  "YONO Lite SBI- Mobile Banking",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.sbi.SBIFreedomPlus",
    },
    # ── HDFC Bank ─────────────────────────────────────────────────────────
    {
        "brand_name":    "HDFC MobileBanking",
        "package_name":  "com.snapwork.hdfc",
        "display_name":  "HDFC Bank MobileBanking App",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.snapwork.hdfc",
    },
    {
        "brand_name":    "HDFC PayZapp",
        "package_name":  "com.enstage.wibmo.hdfc",
        "display_name":  "PayZapp By HDFC Bank",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.enstage.wibmo.hdfc",
    },
    # ── ICICI Bank ────────────────────────────────────────────────────────
    {
        "brand_name":    "ICICI iMobile Pay",
        "package_name":  "com.csam.icici.bank.imobile",
        "display_name":  "iMobile Pay by ICICI Bank",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.csam.icici.bank.imobile",
    },
    # ── Axis Bank ─────────────────────────────────────────────────────────
    {
        "brand_name":    "Axis Mobile",
        "package_name":  "com.axis.mobile",
        "display_name":  "Axis Mobile: Fund Transfer & UPI",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.axis.mobile",
    },
    # ── Punjab National Bank ───────────────────────────────────────────────
    {
        "brand_name":    "PNB ONE",
        "package_name":  "com.mobilebanking.pnb",
        "display_name":  "PNB ONE",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.mobilebanking.pnb",
    },
    # ── Bank of Baroda ─────────────────────────────────────────────────────
    {
        "brand_name":    "BOB World",
        "package_name":  "com.bankofbaroda.mpassbook",
        "display_name":  "BOB World (Bank of Baroda)",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.bankofbaroda.mpassbook",
    },
    # ── Kotak Mahindra Bank ────────────────────────────────────────────────
    {
        "brand_name":    "Kotak Mobile Banking",
        "package_name":  "com.kotak.mobile.banking",
        "display_name":  "Kotak Bank Mobile Banking App",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.kotak.mobile.banking",
    },
    # ── Canara Bank ───────────────────────────────────────────────────────
    {
        "brand_name":    "Canara ai1",
        "package_name":  "com.canarabank.mobility",
        "display_name":  "Canara ai1",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.canarabank.mobility",
    },
    # ── IndusInd Bank ─────────────────────────────────────────────────────
    {
        "brand_name":    "IndusInd Mobile Banking",
        "package_name":  "com.indusind.ibmobile",
        "display_name":  "IndusInd Bank - Mobile Banking",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.indusind.ibmobile",
    },
    # ── UPI / Payment Apps ─────────────────────────────────────────────────
    {
        "brand_name":    "PhonePe",
        "package_name":  "com.phonepe.app",
        "display_name":  "PhonePe- UPI, Payment, Recharge",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.phonepe.app",
    },
    {
        "brand_name":    "Google Pay (Tez)",
        "package_name":  "com.google.android.apps.nbu.paisa.user",
        "display_name":  "Google Pay: Save, Pay, Manage",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.google.android.apps.nbu.paisa.user",
    },
    {
        "brand_name":    "Paytm",
        "package_name":  "net.one97.paytm",
        "display_name":  "Paytm- BHIM UPI Payment App",
        "play_store_url": "https://play.google.com/store/apps/details?id=net.one97.paytm",
    },
    {
        "brand_name":    "BHIM UPI",
        "package_name":  "in.org.npci.upiapp",
        "display_name":  "BHIM- UPI, Money Transfer",
        "play_store_url": "https://play.google.com/store/apps/details?id=in.org.npci.upiapp",
    },
    {
        "brand_name":    "Amazon Pay",
        "package_name":  "com.amazon.mShop.android.shopping",
        "display_name":  "Amazon Shopping",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.amazon.mShop.android.shopping",
    },
    {
        "brand_name":    "MobiKwik",
        "package_name":  "com.mobikwik_new",
        "display_name":  "MobiKwik- UPI, Wallet, Loan",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.mobikwik_new",
    },
    {
        "brand_name":    "Freecharge",
        "package_name":  "com.freecharge.android",
        "display_name":  "Freecharge- Digital Payments App",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.freecharge.android",
    },
    # ── Government / NPCI ─────────────────────────────────────────────────
    {
        "brand_name":    "NPCI BHIM Aadhaar Pay",
        "package_name":  "in.bhimupi.bhimaadhaarpay",
        "display_name":  "BHIM Aadhaar Pay",
        "play_store_url": "https://play.google.com/store/apps/details?id=in.bhimupi.bhimaadhaarpay",
    },
    {
        "brand_name":    "Aadhaar (UIDAI)",
        "package_name":  "in.gov.uidai.maadhaar",
        "display_name":  "mAadhaar",
        "play_store_url": "https://play.google.com/store/apps/details?id=in.gov.uidai.maadhaar",
    },
    {
        "brand_name":    "DigiLocker",
        "package_name":  "in.gov.digilocker",
        "display_name":  "DigiLocker",
        "play_store_url": "https://play.google.com/store/apps/details?id=in.gov.digilocker",
    },
    {
        "brand_name":    "Income Tax India (official)",
        "package_name":  "com.nsdl.sp.android",
        "display_name":  "Income Tax India e-Filing",
        "play_store_url": "https://play.google.com/store/apps/details?id=com.nsdl.sp.android",
    },
    {
        "brand_name":    "IRCTC Rail Connect",
        "package_name":  "cris.in.aretsApp",
        "display_name":  "IRCTC Rail Connect",
        "play_store_url": "https://play.google.com/store/apps/details?id=cris.in.aretsApp",
    },
]

# ---------------------------------------------------------------------------
# Brand keywords used for keyword-match detection
# ---------------------------------------------------------------------------
_BRAND_KEYWORDS: dict[str, str] = {
    "sbi":      "SBI",
    "yono":     "SBI YONO",
    "hdfc":     "HDFC Bank",
    "icici":    "ICICI Bank",
    "axis":     "Axis Bank",
    "phonepe":  "PhonePe",
    "paytm":    "Paytm",
    "bhim":     "BHIM UPI",
    "gpay":     "Google Pay",
    "googlepay":"Google Pay",
    "upi":      "NPCI UPI",
    "neft":     "Banking",
    "npci":     "NPCI",
    "uidai":    "UIDAI",
    "aadhar":   "UIDAI",
    "aadhaar":  "UIDAI",
    "irctc":    "IRCTC",
    "lic":      "LIC",
    "pnb":      "PNB",
    "bob":      "Bank of Baroda",
    "kotak":    "Kotak Bank",
    "canara":   "Canara Bank",
    "indusind": "IndusInd Bank",
    "amazon":   "Amazon Pay",
    "digilocker": "DigiLocker",
    "incometax": "Income Tax India",
}

# Homoglyph substitution map (attacker → legitimate char)
_HOMOGLYPHS: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g",
    "rn": "m",  # common "rn" → "m" attack
    "vv": "w",
    "ll": "ll",
    "ı": "i",   # Turkish dotless-i
    "ο": "o",   # Greek omicron
    "а": "a",   # Cyrillic a
    "е": "e",   # Cyrillic e
    "с": "c",   # Cyrillic c
}


class BrandDetectionService:
    """
    Detects brand impersonation in Android APKs targeting Indian financial users.

    Call refresh_cache() after any golden-master DB write to keep
    the in-memory index up to date.
    """

    def __init__(self) -> None:
        # package_name → entry dict
        self._cache: dict[str, dict[str, Any]] = {}
        # display_name → entry dict (for app-name matching)
        self._display_names: dict[str, dict[str, Any]] = {}
        self._loaded = False

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------

    def load_from_seed(self) -> None:
        """
        Populate the in-memory cache from the built-in seed data.
        Used when no DB is available (unit tests, first-boot before migration).
        """
        for entry in GOLDEN_MASTER_SEED:
            pkg = entry["package_name"]
            self._cache[pkg] = entry
            dn = entry.get("display_name", "")
            if dn:
                self._display_names[dn.lower()] = entry
        self._loaded = True
        logger.info(
            "BrandDetectionService: loaded %d seed entries.", len(self._cache)
        )

    async def refresh_cache(self, db_session=None) -> None:
        """
        Refresh in-memory cache from PostgreSQL golden_master table.
        Falls back to seed data if DB is unavailable.
        """
        if db_session is None:
            self.load_from_seed()
            return

        try:
            from sqlalchemy import select  # noqa: PLC0415
            from app.models.golden_master import GoldenMaster  # noqa: PLC0415

            rows = (await db_session.execute(select(GoldenMaster))).scalars().all()
            new_cache: dict[str, dict[str, Any]] = {}
            new_display: dict[str, dict[str, Any]] = {}

            for row in rows:
                entry = {
                    "brand_name":    row.brand_name,
                    "package_name":  row.package_name,
                    "icon_phash":    row.icon_phash,
                    "sha256_official": row.sha256_official,
                    "play_store_url": row.play_store_url,
                    "display_name":  getattr(row, "display_name", row.brand_name),
                }
                new_cache[row.package_name] = entry
                dn = entry["display_name"]
                if dn:
                    new_display[dn.lower()] = entry

            self._cache = new_cache
            self._display_names = new_display
            self._loaded = True
            logger.info(
                "BrandDetectionService: refreshed cache — %d entries.", len(self._cache)
            )
        except Exception as exc:
            logger.warning(
                "BrandDetectionService: DB refresh failed (%s), falling back to seed.", exc
            )
            self.load_from_seed()

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.load_from_seed()

    # ------------------------------------------------------------------
    # Public detection API
    # ------------------------------------------------------------------

    def check_package_name_impersonation(self, package_name: str) -> dict[str, Any]:
        """
        Check if a package name impersonates a known brand.

        Returns dict with keys:
          impersonates  : str | None  — matched brand name
          confidence    : float       — 0.0–1.0
          method        : str         — "legitimate"|"typosquat"|"keyword"|"homoglyph"
          matched_pkg   : str | None  — closest golden-master package
        """
        self._ensure_loaded()
        pkg = package_name.lower().strip()

        # ── 1. Exact match → legitimate ──────────────────────────────────
        if pkg in self._cache:
            return {
                "impersonates": None,
                "confidence": 1.0,
                "method": "legitimate",
                "matched_pkg": pkg,
            }

        # ── 2. Fuzzy match (SequenceMatcher) ─────────────────────────────
        best_ratio = 0.0
        best_pkg   = None
        best_brand = None

        for gm_pkg, entry in self._cache.items():
            ratio = SequenceMatcher(None, pkg, gm_pkg).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_pkg   = gm_pkg
                best_brand = entry["brand_name"]

        if best_ratio >= 0.92:
            return {
                "impersonates": best_brand,
                "confidence":   round(best_ratio, 3),
                "method":       "typosquat",
                "matched_pkg":  best_pkg,
            }

        # ── 3. Homoglyph normalization then fuzzy match ───────────────────
        normalized = self._normalize_homoglyphs(pkg)
        if normalized != pkg:
            for gm_pkg, entry in self._cache.items():
                ratio = SequenceMatcher(None, normalized, gm_pkg).ratio()
                if ratio >= 0.88:
                    return {
                        "impersonates": entry["brand_name"],
                        "confidence":   round(ratio * 0.95, 3),  # slight penalty
                        "method":       "homoglyph",
                        "matched_pkg":  gm_pkg,
                    }

        # ── 4. Brand keyword presence ─────────────────────────────────────
        hit = self._keyword_match(pkg)
        if hit:
            return {
                "impersonates": hit,
                "confidence":   0.70,
                "method":       "keyword",
                "matched_pkg":  None,
            }

        # ── 5. Moderate fuzzy match (suspicious but not definitive) ───────
        if best_ratio >= 0.80:
            return {
                "impersonates": best_brand,
                "confidence":   round(best_ratio * 0.85, 3),
                "method":       "typosquat",
                "matched_pkg":  best_pkg,
            }

        return {"impersonates": None, "confidence": 0.0, "method": "none", "matched_pkg": None}

    def check_icon_impersonation(self, apk_icon_phash: str) -> dict[str, Any]:
        """
        Compare APK icon perceptual hash against golden master via Hamming distance.

        phash_distance < 10  → highly similar  (confidence ≥ 0.90)
        phash_distance 10-20 → suspicious      (confidence 0.60–0.89)
        phash_distance > 20  → dissimilar      (confidence < 0.60, not flagged)
        """
        self._ensure_loaded()

        if not apk_icon_phash:
            return {"impersonates": None, "confidence": 0.0, "phash_distance": -1}

        best_dist  = 999
        best_brand = None

        try:
            apk_hash_int = int(apk_icon_phash, 16)
        except (ValueError, TypeError):
            logger.debug("Invalid phash format: %s", apk_icon_phash)
            return {"impersonates": None, "confidence": 0.0, "phash_distance": -1}

        for entry in self._cache.values():
            gm_phash = entry.get("icon_phash")
            if not gm_phash:
                continue
            try:
                dist = bin(apk_hash_int ^ int(gm_phash, 16)).count("1")
                if dist < best_dist:
                    best_dist  = dist
                    best_brand = entry["brand_name"]
            except (ValueError, TypeError):
                continue

        if best_dist > 20:
            return {"impersonates": None, "confidence": 0.0, "phash_distance": best_dist}

        # Confidence: distance 0 → 1.0, distance 20 → 0.5
        confidence = round(max(0.5, 1.0 - (best_dist / 20.0)), 3)

        return {
            "impersonates":  best_brand,
            "confidence":    confidence,
            "phash_distance": best_dist,
        }

    def check_app_name_impersonation(self, app_name: str) -> dict[str, Any]:
        """
        Check app display name for brand impersonation via fuzzy matching.
        """
        self._ensure_loaded()

        if not app_name:
            return {"impersonates": None, "confidence": 0.0, "method": "none"}

        name_lower = app_name.lower().strip()

        # Exact display-name match → legitimate
        if name_lower in self._display_names:
            return {"impersonates": None, "confidence": 1.0, "method": "legitimate"}

        # Fuzzy match against known display names
        best_ratio = 0.0
        best_brand = None

        for dn_lower, entry in self._display_names.items():
            ratio = SequenceMatcher(None, name_lower, dn_lower).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_brand = entry["brand_name"]

        if best_ratio >= 0.80:
            return {
                "impersonates": best_brand,
                "confidence":   round(best_ratio, 3),
                "method":       "fuzzy_name",
            }

        # Keyword check on display name
        hit = self._keyword_match(name_lower)
        if hit:
            return {
                "impersonates": hit,
                "confidence":   0.65,
                "method":       "keyword_name",
            }

        return {"impersonates": None, "confidence": 0.0, "method": "none"}

    def run_full_brand_check(
        self,
        package_name: str,
        app_name: str,
        icon_phash: str | None,
    ) -> dict[str, Any]:
        """
        Run all three checks and return the highest-confidence result.

        Returns
        -------
        dict with keys:
            impersonates    : str | None
            confidence      : float
            method          : str
            is_impersonation: bool   — True if confidence > 0.70
            evidence        : list   — all non-zero hits for audit trail
        """
        self._ensure_loaded()

        evidence: list[dict] = []

        pkg_result  = self.check_package_name_impersonation(package_name)
        name_result = self.check_app_name_impersonation(app_name)
        icon_result = self.check_icon_impersonation(icon_phash or "")

        if pkg_result["confidence"] > 0:
            evidence.append({"check": "package_name", **pkg_result})
        if name_result["confidence"] > 0:
            evidence.append({"check": "app_name", **name_result})
        if icon_result["confidence"] > 0:
            evidence.append({"check": "icon_phash", **icon_result})

        # Legitimate exact match on package name overrides everything
        if pkg_result.get("method") == "legitimate":
            return {
                "impersonates":     None,
                "confidence":       1.0,
                "method":           "legitimate",
                "is_impersonation": False,
                "evidence":         evidence,
            }

        # Pick the highest-confidence suspicious hit
        best = max(evidence, key=lambda x: x["confidence"]) if evidence else {}
        confidence   = best.get("confidence", 0.0)
        impersonates = best.get("impersonates")
        method       = best.get("check", "none")

        return {
            "impersonates":     impersonates,
            "confidence":       confidence,
            "method":           method,
            "is_impersonation": bool(impersonates and confidence >= 0.70),
            "evidence":         evidence,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_homoglyphs(text: str) -> str:
        """
        Apply NFKD normalization + common homoglyph substitutions
        to expose visually-similar package names.
        """
        # Unicode normalization removes combining chars (e.g. Cyrillic lookalikes)
        normalized = unicodedata.normalize("NFKD", text)
        normalized = "".join(c for c in normalized if not unicodedata.combining(c))

        # Apply known homoglyph substitutions
        for fake, real in _HOMOGLYPHS.items():
            normalized = normalized.replace(fake, real)

        return normalized

    @staticmethod
    def _keyword_match(text: str) -> str | None:
        """
        Return brand name if any registered brand keyword appears in text.
        Uses word-boundary-like matching on period-split package components.
        """
        # Split package name into components for less ambiguous matching
        parts = re.split(r"[.\-_]", text)
        for part in parts:
            hit = _BRAND_KEYWORDS.get(part.lower())
            if hit:
                return hit

        # Also check full string for longer keywords (e.g. "phonepe", "incometax")
        text_no_sep = re.sub(r"[.\-_]", "", text.lower())
        for kw, brand in _BRAND_KEYWORDS.items():
            if len(kw) >= 5 and kw in text_no_sep:
                return brand

        return None


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_brand_service: BrandDetectionService | None = None


def get_brand_service() -> BrandDetectionService:
    """Return module-level singleton, loading seed data on first call."""
    global _brand_service
    if _brand_service is None:
        _brand_service = BrandDetectionService()
        _brand_service.load_from_seed()
    return _brand_service
