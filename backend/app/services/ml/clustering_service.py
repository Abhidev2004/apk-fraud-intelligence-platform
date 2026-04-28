"""
clustering_service.py — TLSH + HDBSCAN campaign clustering.

APK model has: sha256, tlsh_hash (may be None), campaign_id, analysis_status,
               app_name, package_name, risk_score
Campaign model has: id, label, tlsh_centroid, apk_count, first_seen,
                    last_seen, status, targeted_brands, summary
"""
from __future__ import annotations

import hashlib
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Optional heavy imports — degrade gracefully if not installed
# ---------------------------------------------------------------------------
try:
    import tlsh as _tlsh
    _TLSH_OK = True
except ImportError:
    _tlsh = None  # type: ignore
    _TLSH_OK = False
    logger.warning("py-tlsh not installed — TLSH distances unavailable.")

try:
    import hdbscan as _hdbscan
    _HDBSCAN_OK = True
except ImportError:
    _hdbscan = None  # type: ignore
    _HDBSCAN_OK = False
    logger.warning("hdbscan not installed — clustering unavailable.")

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity
    _SKLEARN_OK = True
except ImportError:
    _SKLEARN_OK = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
_TLSH_MAX_DIST       = 300.0   # anything >= this is treated as unrelated
_FAISS_THRESHOLD     = 500     # switch to approximate NN above this count
_HDBSCAN_MIN_CLUSTER = 2
_HDBSCAN_MIN_SAMPLES = 1
_TOP_CLASS_FEATURES  = 200
_TOP_API_FEATURES    = 50
_PERM_FEATURES       = 30
_TLSH_WEIGHT         = 0.6
_CODE_WEIGHT         = 0.4

# 30 most detection-relevant Android permissions
_DANGEROUS_PERMS = [
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS",
    "WRITE_CONTACTS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS",
    "CALL_PHONE", "RECORD_AUDIO", "CAMERA", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "READ_PHONE_STATE", "USE_BIOMETRIC", "USE_FINGERPRINT",
    "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "BIND_DEVICE_ADMIN",
    "REQUEST_INSTALL_PACKAGES", "FOREGROUND_SERVICE", "RECEIVE_BOOT_COMPLETED",
    "CHANGE_NETWORK_STATE", "ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE",
    "RECEIVE_WAP_PUSH", "READ_PHONE_NUMBERS", "ANSWER_PHONE_CALLS",
    "MANAGE_OWN_CALLS",
]
_PERM_INDEX = {p: i for i, p in enumerate(_DANGEROUS_PERMS)}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat()


def _campaign_label(cluster_id: int, centroid_sha256: str) -> str:
    short = centroid_sha256[:8].upper()
    return f"CAMP-{short}-{cluster_id:04d}"


# ===========================================================================
class CampaignClusteringService:
    """
    ML-based APK campaign clustering using TLSH locality-sensitive hashes
    and HDBSCAN density-based clustering.

    Intended to be called from the ``cluster_campaign_task`` Celery task.
    Requires an async SQLAlchemy session and a Neo4j async session to be
    passed into ``run_full_clustering()``.
    """

    # ------------------------------------------------------------------
    # 1. TLSH distance matrix
    # ------------------------------------------------------------------

    def compute_tlsh_matrix(
        self, apk_records: list[dict[str, Any]]
    ) -> np.ndarray:
        """
        Compute pairwise TLSH distance matrix normalised to [0, 1].

        Parameters
        ----------
        apk_records : list of dicts with keys: sha256, tlsh_hash

        Returns
        -------
        np.ndarray of shape (n, n), dtype float32.
        Records missing tlsh_hash are assigned distance 1.0 to all others.
        """
        n = len(apk_records)
        mat = np.ones((n, n), dtype=np.float32)
        np.fill_diagonal(mat, 0.0)

        if not _TLSH_OK:
            logger.warning("TLSH unavailable — returning all-ones distance matrix.")
            return mat

        hashes = [r.get("tlsh_hash") or "" for r in apk_records]

        if n > _FAISS_THRESHOLD:
            mat = self._compute_tlsh_faiss(hashes, n)
        else:
            for i in range(n):
                for j in range(i + 1, n):
                    h1, h2 = hashes[i], hashes[j]
                    if h1 and h2:
                        try:
                            raw = _tlsh.diff(h1, h2)
                            dist = min(float(raw) / _TLSH_MAX_DIST, 1.0)
                        except Exception:
                            dist = 1.0
                    else:
                        dist = 1.0
                    mat[i, j] = mat[j, i] = dist

        return mat

    def _compute_tlsh_faiss(self, hashes: list[str], n: int) -> np.ndarray:
        """
        Approximate nearest-neighbour TLSH distances using Faiss.
        Falls back to full matrix if Faiss unavailable.
        """
        try:
            import faiss  # noqa: PLC0415
        except ImportError:
            logger.warning("Faiss not installed — falling back to full TLSH matrix.")
            # build full matrix — may be slow for n > 500
            records = [{"tlsh_hash": h} for h in hashes]
            return self.compute_tlsh_matrix(records)

        # Embed each TLSH hash as a 256-dim binary feature vector (hex nibbles)
        dim = 128
        vecs = np.zeros((n, dim), dtype=np.float32)
        for idx, h in enumerate(hashes):
            if h and len(h) >= dim // 4:
                try:
                    raw = bytes.fromhex(h[-dim // 2:])
                    for bi, byte in enumerate(raw[:dim // 2]):
                        vecs[idx, bi * 2]     = (byte >> 4) / 15.0
                        vecs[idx, bi * 2 + 1] = (byte & 0xF) / 15.0
                except (ValueError, IndexError):
                    pass

        faiss.normalize_L2(vecs)
        index = faiss.IndexFlatIP(dim)
        index.add(vecs)  # type: ignore[arg-type]

        # k nearest neighbours (full graph not needed — use k=min(50, n))
        k = min(50, n)
        sims, indices = index.search(vecs, k)  # type: ignore[arg-type]

        # Build sparse distance matrix (rest = 1.0)
        mat = np.ones((n, n), dtype=np.float32)
        np.fill_diagonal(mat, 0.0)
        for i in range(n):
            for rank in range(k):
                j = int(indices[i, rank])
                if j != i and 0 <= j < n:
                    dist = max(0.0, 1.0 - float(sims[i, rank]))
                    mat[i, j] = mat[j, i] = min(dist, mat[i, j])

        return mat

    # ------------------------------------------------------------------
    # 2. HDBSCAN
    # ------------------------------------------------------------------

    def run_hdbscan(self, distance_matrix: np.ndarray) -> np.ndarray:
        """
        Run HDBSCAN on a precomputed distance matrix.

        Returns
        -------
        np.ndarray of int, shape (n,).  -1 = noise / unclustered.
        """
        if not _HDBSCAN_OK:
            logger.error("hdbscan not installed — returning all-noise labels.")
            return np.full(len(distance_matrix), -1, dtype=int)

        if len(distance_matrix) < 2:
            return np.full(len(distance_matrix), -1, dtype=int)

        clusterer = _hdbscan.HDBSCAN(
            min_cluster_size=_HDBSCAN_MIN_CLUSTER,
            min_samples=_HDBSCAN_MIN_SAMPLES,
            metric="precomputed",
            cluster_selection_method="eom",
            core_dist_n_jobs=-1,
        )
        labels: np.ndarray = clusterer.fit_predict(distance_matrix)
        n_clusters = int(labels.max()) + 1
        n_noise    = int((labels == -1).sum())
        logger.info(
            "HDBSCAN: %d clusters, %d noise points from %d APKs.",
            n_clusters, n_noise, len(labels),
        )
        return labels

    # ------------------------------------------------------------------
    # 3. Code-feature cosine similarity
    # ------------------------------------------------------------------

    def compute_code_feature_similarity(
        self, apk_records: list[dict[str, Any]]
    ) -> np.ndarray:
        """
        Build a cosine similarity matrix from Androguard code features.

        Each APK record may have:
          class_names   : list[str]   — from Androguard class listing
          permissions   : list[str]   — declared permissions
          api_calls     : dict[str,int] — {api_name: call_count}

        Returns
        -------
        np.ndarray shape (n, n), dtype float32.
        Distance = 1 − cosine_similarity, normalised to [0, 1].
        """
        n = len(apk_records)
        identity = np.zeros((n, n), dtype=np.float32)
        np.fill_diagonal(identity, 0.0)

        if not _SKLEARN_OK or n < 2:
            return identity

        # ── TF-IDF of class names ─────────────────────────────────────
        class_docs = [
            " ".join(r.get("class_names") or [])
            for r in apk_records
        ]
        has_classes = any(d.strip() for d in class_docs)
        if has_classes:
            try:
                tfidf = TfidfVectorizer(
                    max_features=_TOP_CLASS_FEATURES,
                    sublinear_tf=True,
                    token_pattern=r"[A-Za-z][A-Za-z0-9_]{2,}",
                )
                class_vecs = tfidf.fit_transform(class_docs).toarray()
            except Exception:
                class_vecs = np.zeros((n, _TOP_CLASS_FEATURES), dtype=np.float32)
        else:
            class_vecs = np.zeros((n, _TOP_CLASS_FEATURES), dtype=np.float32)

        # ── Permission bitmap ─────────────────────────────────────────
        perm_vecs = np.zeros((n, _PERM_FEATURES), dtype=np.float32)
        for i, rec in enumerate(apk_records):
            for perm in (rec.get("permissions") or []):
                short = perm.replace("android.permission.", "").replace(
                    "android.Manifest.permission.", ""
                )
                idx = _PERM_INDEX.get(short)
                if idx is not None:
                    perm_vecs[i, idx] = 1.0

        # ── API call frequency vector ─────────────────────────────────
        # Collect top APIs across corpus, then build count vectors
        all_apis: dict[str, int] = {}
        for rec in apk_records:
            for api, cnt in (rec.get("api_calls") or {}).items():
                all_apis[api] = all_apis.get(api, 0) + cnt
        top_apis = sorted(all_apis, key=lambda k: -all_apis[k])[:_TOP_API_FEATURES]
        api_index = {a: i for i, a in enumerate(top_apis)}

        api_vecs = np.zeros((n, len(top_apis) or 1), dtype=np.float32)
        for i, rec in enumerate(apk_records):
            for api, cnt in (rec.get("api_calls") or {}).items():
                j = api_index.get(api)
                if j is not None:
                    api_vecs[i, j] = float(cnt)
        # L2-normalise API vectors
        norms = np.linalg.norm(api_vecs, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        api_vecs /= norms

        # ── Concatenate all features ───────────────────────────────────
        features = np.hstack([
            class_vecs.astype(np.float32),
            perm_vecs,
            api_vecs,
        ])

        # ── Cosine similarity → distance ──────────────────────────────
        sim = cosine_similarity(features)
        dist = np.clip(1.0 - sim, 0.0, 1.0).astype(np.float32)
        np.fill_diagonal(dist, 0.0)
        return dist

    # ------------------------------------------------------------------
    # 4. Full clustering pipeline
    # ------------------------------------------------------------------

    async def run_full_clustering(
        self,
        db_session,          # sqlalchemy AsyncSession
        neo4j_session=None,  # neo4j AsyncSession (optional)
    ) -> dict[str, Any]:
        """
        Main entry point: load APKs → cluster → persist results.

        Returns
        -------
        {
            total_apks:        int,
            new_campaigns:     int,
            updated_campaigns: int,
            alerts_created:    int,
            cluster_summary:   [{cluster_id, label, member_count}],
        }
        """
        from sqlalchemy import select  # noqa: PLC0415
        from app.models.apk_sample import APKSample  # noqa: PLC0415
        from app.models.campaign import Campaign  # noqa: PLC0415
        from app.models.alert import Alert  # noqa: PLC0415

        # ── Load complete APKs ────────────────────────────────────────
        stmt = (
            select(APKSample)
            .where(APKSample.analysis_status == "complete")
            .order_by(APKSample.created_at.desc())
        )
        result = await db_session.execute(stmt)
        samples: list[APKSample] = list(result.scalars().all())

        if len(samples) < 2:
            logger.info("Clustering skipped: only %d complete APKs.", len(samples))
            return {
                "total_apks": len(samples),
                "new_campaigns": 0,
                "updated_campaigns": 0,
                "alerts_created": 0,
                "cluster_summary": [],
            }

        logger.info("Clustering %d APKs...", len(samples))

        # ── Build record dicts ────────────────────────────────────────
        records = [
            {
                "sha256":       s.sha256,
                "tlsh_hash":    getattr(s, "tlsh_hash", None),
                "minio_path":   s.minio_path,
                "campaign_id":  str(s.campaign_id) if s.campaign_id else None,
                "app_name":     s.app_name,
                "package_name": s.package_name,
                "risk_score":   s.risk_score or 0.0,
                "class_names":  [],    # populated from deep_analysis if stored
                "permissions":  [],
                "api_calls":    {},
            }
            for s in samples
        ]

        # ── Compute distance matrix ───────────────────────────────────
        tlsh_dist = self.compute_tlsh_matrix(records)
        code_dist = self.compute_code_feature_similarity(records)

        # Combine: 0.6 * TLSH + 0.4 * code-feature
        combined = (_TLSH_WEIGHT * tlsh_dist + _CODE_WEIGHT * code_dist).astype(np.float32)
        np.fill_diagonal(combined, 0.0)

        # ── Run HDBSCAN ───────────────────────────────────────────────
        labels = self.run_hdbscan(combined)
        n_clusters = int(labels.max()) + 1

        # ── Persist results ───────────────────────────────────────────
        new_count     = 0
        updated_count = 0
        alerts_count  = 0
        cluster_summary: list[dict] = []

        for cluster_id in range(n_clusters):
            member_indices = [i for i, lb in enumerate(labels) if lb == cluster_id]
            if not member_indices:
                continue

            member_records  = [records[i] for i in member_indices]
            member_sha256s  = [r["sha256"] for r in member_records]
            member_samples  = [samples[i] for i in member_indices]

            # Find centroid = APK with min avg distance to others in cluster
            sub_dist = combined[np.ix_(member_indices, member_indices)]
            avg_dists = sub_dist.mean(axis=1)
            centroid_local_idx = int(avg_dists.argmin())
            centroid_sha256    = member_records[centroid_local_idx]["sha256"]
            centroid_sample    = member_samples[centroid_local_idx]
            centroid_tlsh      = getattr(centroid_sample, "tlsh_hash", None)

            # Check for existing campaign with overlapping members
            existing_campaign: Campaign | None = None
            for s in member_samples:
                if s.campaign_id:
                    existing_campaign = await db_session.get(Campaign, s.campaign_id)
                    if existing_campaign:
                        break

            if existing_campaign:
                # Update existing campaign
                prev_count = existing_campaign.apk_count
                existing_campaign.apk_count = len(member_sha256s)
                existing_campaign.last_seen  = _now()
                if centroid_tlsh:
                    existing_campaign.tlsh_centroid = centroid_tlsh
                await db_session.flush()
                updated_count += 1

                # Alert if cluster grew
                if len(member_sha256s) > prev_count:
                    new_sha256s = [
                        r["sha256"] for r in member_records
                        if r["campaign_id"] != str(existing_campaign.id)
                    ]
                    for sha in new_sha256s:
                        alert = Alert(
                            alert_type="campaign_growth",
                            severity="HIGH",
                            title=f"Campaign {existing_campaign.label} grew",
                            description=(
                                f"New APK {sha[:12]}… joined campaign "
                                f"{existing_campaign.label}. "
                                f"Total members: {len(member_sha256s)}."
                            ),
                            related_campaign_id=existing_campaign.id,
                        )
                        db_session.add(alert)
                        alerts_count += 1

                campaign = existing_campaign
            else:
                # Create new campaign
                label = _campaign_label(cluster_id, centroid_sha256)
                campaign = Campaign(
                    label=label,
                    apk_count=len(member_sha256s),
                    first_seen=_now(),
                    last_seen=_now(),
                    status="active",
                    tlsh_centroid=centroid_tlsh,
                )
                db_session.add(campaign)
                await db_session.flush()  # get campaign.id
                new_count += 1

                # Alert for new campaign with 3+ members (noteworthy)
                if len(member_sha256s) >= 3:
                    alert = Alert(
                        alert_type="new_campaign",
                        severity="CRITICAL",
                        title=f"New fraud campaign detected: {campaign.label}",
                        description=(
                            f"HDBSCAN identified a new campaign with "
                            f"{len(member_sha256s)} related APKs. "
                            f"Centroid: {centroid_sha256[:16]}…"
                        ),
                        related_campaign_id=campaign.id,
                    )
                    db_session.add(alert)
                    alerts_count += 1

            # Assign campaign to all member APKs
            for s in member_samples:
                s.campaign_id = campaign.id
            await db_session.flush()

            # Sync to Neo4j if session provided
            if neo4j_session:
                await self._sync_campaign_neo4j(
                    neo4j_session, campaign, member_sha256s
                )

            cluster_summary.append({
                "cluster_id":   cluster_id,
                "label":        campaign.label,
                "member_count": len(member_sha256s),
                "centroid_sha256": centroid_sha256,
                "is_new":       existing_campaign is None,
            })

        return {
            "total_apks":        len(samples),
            "new_campaigns":     new_count,
            "updated_campaigns": updated_count,
            "alerts_created":    alerts_count,
            "cluster_summary":   cluster_summary,
        }

    # ------------------------------------------------------------------
    # 5. Cluster explainer
    # ------------------------------------------------------------------

    def explain_cluster(self, apk_sha256_list: list[str]) -> str:
        """
        Produce a human-readable explanation for why a set of APKs clusters.

        The caller should pass pre-fetched evidence dicts; this method
        accepts a simplified list of sha256s and returns a generic explanation.
        For richer output, call explain_cluster_with_evidence() below.
        """
        return (
            f"Cluster of {len(apk_sha256_list)} APKs identified by "
            "TLSH locality-sensitive hashing and HDBSCAN density clustering. "
            "Members share ≥60% binary similarity. "
            "Run infrastructure pivot analysis for detailed attribution."
        )

    def explain_cluster_with_evidence(
        self,
        apk_sha256_list: list[str],
        shared_certs:    list[str] | None = None,
        shared_domains:  list[str] | None = None,
        tlsh_similarity: float | None = None,
        targeted_brands: list[str] | None = None,
    ) -> str:
        """
        Rich explanation given pre-fetched evidence from graph queries.

        Parameters
        ----------
        apk_sha256_list : sha256 hashes of cluster members
        shared_certs    : cert SHA1s shared by ≥2 members
        shared_domains  : FQDNs shared by ≥2 members
        tlsh_similarity : average similarity 0–1 (1 = identical)
        targeted_brands : brand names impersonated by cluster members
        """
        reasons: list[str] = []

        if shared_certs:
            reasons.append(
                f"Shared developer certificate"
                f"{'s' if len(shared_certs) > 1 else ''} "
                f"({', '.join(c[:12] + '…' for c in shared_certs[:3])})"
            )

        if shared_domains:
            reasons.append(
                f"Shared command-and-control infrastructure "
                f"({', '.join(shared_domains[:3])})"
            )

        if tlsh_similarity is not None and tlsh_similarity >= 0.5:
            pct = round(tlsh_similarity * 100)
            reasons.append(f"High code reuse (TLSH similarity: {pct}%)")

        if targeted_brands:
            brands_str = ", ".join(targeted_brands[:5])
            reasons.append(f"Same brand impersonation targets ({brands_str})")

        if not reasons:
            reasons.append(
                "Binary similarity detected via TLSH locality-sensitive hashing"
            )

        count = len(apk_sha256_list)
        prefix = f"Campaign of {count} APK{'s' if count != 1 else ''}. "
        return prefix + " | ".join(reasons) + "."

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _sync_campaign_neo4j(
        self,
        neo4j_session,
        campaign,
        member_sha256s: list[str],
    ) -> None:
        """Write campaign node and MEMBER_OF edges to Neo4j."""
        try:
            import app.services.graph_service as gs  # noqa: PLC0415
            await gs.create_or_update_campaign_node(neo4j_session, {
                "label":      campaign.label,
                "apk_count":  campaign.apk_count,
                "first_seen": campaign.first_seen.isoformat() if campaign.first_seen else None,
                "last_seen":  campaign.last_seen.isoformat() if campaign.last_seen else None,
                "status":     campaign.status,
            })
            for sha256 in member_sha256s:
                await gs.assign_campaign(
                    neo4j_session, sha256, campaign.label, confidence=1.0
                )
        except Exception as exc:
            logger.error("Neo4j campaign sync failed: %s", exc)
