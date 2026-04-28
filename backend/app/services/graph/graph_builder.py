"""
graph_builder.py — High-level graph population orchestrator.

Sits above graph_service.py (raw Cypher helpers) and ties together
all analysis results into the Neo4j knowledge graph in the correct
dependency order.

Usage (from Celery task)
------------------------
    from neo4j import AsyncGraphDatabase
    from app.services.graph.graph_builder import GraphBuilder

    async with driver.session() as neo4j_session:
        builder = GraphBuilder(neo4j_session)
        await builder.ingest_apk_analysis(apk_id, analysis_results)

analysis_results dict schema
----------------------------
{
    "sha256":        str,
    "package_name":  str,
    "app_name":      str,
    "risk_score":    float,          # 0–100
    "risk_level":    str,            # LOW|MEDIUM|HIGH|CRITICAL
    "first_seen":    str | None,     # ISO-8601

    # From MobSF / Androguard
    "certificates": [
        {
            "sha1":          str,
            "subject_cn":    str | None,
            "is_self_signed": bool,
        }
    ],

    # From APKLeaks / enrichment
    "domains": [
        {
            "fqdn":          str,
            "call_type":     str,          # c2|download|phishing|api|unknown
            "ip_addresses":  [str],        # resolved IPs (may be empty)
            "abuse_score":   int | None,
            "is_phishing":   bool,
            "country_code":  str | None,
        }
    ],

    # From BrandDetectionService
    "brand_impersonation": {
        "is_impersonation": bool,
        "impersonates":     str | None,   # brand name
        "confidence":       float,
        "method":           str,
    } | None,

    # Campaign membership (set by cluster_campaign_task)
    "campaign_id": str | None,
}
"""
from __future__ import annotations

import logging
import math
import random
from datetime import datetime, timezone
from typing import Any

from neo4j import AsyncSession

import app.services.graph_service as gs

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Sigma.js node-type colour palette
# ---------------------------------------------------------------------------
_NODE_COLORS: dict[str, str] = {
    "APK":         "#ef4444",   # red
    "Certificate": "#f59e0b",   # amber
    "Domain":      "#3b82f6",   # blue
    "IPAddress":   "#10b981",   # green
    "Campaign":    "#8b5cf6",   # purple
    "Brand":       "#ec4899",   # pink
}

_NODE_BASE_SIZE: dict[str, float] = {
    "APK":         12.0,
    "Certificate": 8.0,
    "Domain":      8.0,
    "IPAddress":   6.0,
    "Campaign":    20.0,
    "Brand":       14.0,
}

_MAX_VIZ_NODES = 200   # hard cap for Sigma.js performance


# ---------------------------------------------------------------------------
# Shared cert threshold — if a certificate signs > this many APKs, flag it
# ---------------------------------------------------------------------------
_SHARED_CERT_APK_THRESHOLD = 1


class GraphBuilder:
    """
    Orchestrates all Neo4j write operations after APK analysis completes.

    Parameters
    ----------
    session : neo4j.AsyncSession
        An open Neo4j async driver session.  The caller is responsible for
        opening/closing it (use as context manager).
    """

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    # ======================================================================
    # Public API
    # ======================================================================

    async def ingest_apk_analysis(
        self,
        apk_id: str,
        analysis_results: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Master function: orchestrates all graph operations after analysis.

        Steps
        -----
        1. Create / update APK node
        2. Create Certificate nodes + SIGNED_BY edges
        3. Detect shared-certificate campaigns
        4. Create Domain nodes + CALLS edges + IP subgraph
        5. Brand impersonation link
        6. Shared-infrastructure detection & logging
        7. Campaign membership (if already assigned by clustering)

        Returns a summary dict with counts of nodes/edges written and
        any campaign flags raised.
        """
        sha256 = analysis_results.get("sha256", apk_id)
        summary: dict[str, Any] = {
            "sha256":           sha256,
            "apk_id":           apk_id,
            "nodes_written":    0,
            "edges_written":    0,
            "campaign_flags":   [],
            "shared_cert_apks": [],
        }

        # ── Step 1: APK node ─────────────────────────────────────────────
        logger.info("[GraphBuilder] Step 1 — APK node: %s", sha256)
        await gs.create_or_update_apk_node(self._s, {
            "sha256":       sha256,
            "package_name": analysis_results.get("package_name"),
            "app_name":     analysis_results.get("app_name"),
            "risk_score":   analysis_results.get("risk_score"),
            "risk_level":   analysis_results.get("risk_level"),
            "first_seen":   analysis_results.get("first_seen", _now_iso()),
            "campaign_id":  analysis_results.get("campaign_id"),
        })
        summary["nodes_written"] += 1

        # ── Step 2 & 3: Certificates + shared-cert detection ──────────────
        certs = analysis_results.get("certificates") or []
        for cert in certs:
            cert_sha1 = cert.get("sha1")
            if not cert_sha1:
                continue

            logger.debug("[GraphBuilder] Step 2 — Certificate: %s", cert_sha1)
            await gs.create_or_update_certificate_node(self._s, {
                "sha1":          cert_sha1,
                "subject_cn":    cert.get("subject_cn"),
                "is_self_signed": cert.get("is_self_signed", False),
            })
            summary["nodes_written"] += 1

            await gs.link_apk_to_certificate(self._s, sha256, cert_sha1)
            summary["edges_written"] += 1

            # Step 3: Check sibling APKs on same cert
            siblings = await gs.find_certificate_siblings(self._s, cert_sha1)
            # find_certificate_siblings includes self — filter it out
            sibling_sha256s = [
                a["sha256"] for a in siblings
                if a.get("sha256") and a["sha256"] != sha256
            ]
            if len(sibling_sha256s) > _SHARED_CERT_APK_THRESHOLD:
                logger.warning(
                    "[GraphBuilder] Shared cert %s — signed by %d other APKs: %s",
                    cert_sha1, len(sibling_sha256s), sibling_sha256s[:5],
                )
                summary["shared_cert_apks"].extend(sibling_sha256s)
                summary["campaign_flags"].append({
                    "reason":       "shared_certificate",
                    "cert_sha1":    cert_sha1,
                    "sibling_count": len(sibling_sha256s),
                    "siblings":     sibling_sha256s[:10],
                })
                # Increment apk_count on the cert node
                await gs.create_or_update_certificate_node(self._s, {
                    "sha1":      cert_sha1,
                    "apk_count": len(sibling_sha256s) + 1,
                })

        # ── Step 4: Domains + IPs ─────────────────────────────────────────
        domains = analysis_results.get("domains") or []
        shared_domain_candidates: list[str] = []

        for dom in domains:
            fqdn = dom.get("fqdn", "").strip().lower()
            if not fqdn:
                continue

            logger.debug("[GraphBuilder] Step 4 — Domain: %s", fqdn)
            await gs.create_or_update_domain_node(self._s, {
                "fqdn":         fqdn,
                "abuse_score":  dom.get("abuse_score"),
                "is_phishing":  dom.get("is_phishing", False),
                "country_code": dom.get("country_code"),
            })
            summary["nodes_written"] += 1

            await gs.link_apk_to_domain(
                self._s, sha256, fqdn,
                call_type=dom.get("call_type", "unknown"),
            )
            summary["edges_written"] += 1
            shared_domain_candidates.append(fqdn)

            # Resolved IPs
            for ip_addr in dom.get("ip_addresses") or []:
                ip_addr = ip_addr.strip()
                if not ip_addr:
                    continue
                await gs.create_or_update_ip_node(self._s, {"address": ip_addr})
                await gs.link_domain_to_ip(self._s, fqdn, ip_addr)
                summary["nodes_written"] += 1
                summary["edges_written"] += 1

        # ── Step 5: Brand impersonation ───────────────────────────────────
        brand_hit = analysis_results.get("brand_impersonation")
        if brand_hit and brand_hit.get("is_impersonation"):
            brand_name = brand_hit.get("impersonates")
            if brand_name:
                logger.info(
                    "[GraphBuilder] Step 5 — Impersonates brand: %s (confidence %.2f)",
                    brand_name, brand_hit.get("confidence", 0.0),
                )
                await gs.create_or_update_brand_node(self._s, {"name": brand_name})
                await gs.link_apk_to_brand(
                    self._s, sha256, brand_name,
                    similarity_score=brand_hit.get("confidence", 0.0),
                    method=brand_hit.get("method", "unknown"),
                )
                summary["nodes_written"] += 1
                summary["edges_written"] += 1

        # ── Step 6: Shared infrastructure detection ───────────────────────
        if shared_domain_candidates:
            logger.debug("[GraphBuilder] Step 6 — Shared infra check")
            pivot = await self.find_infrastructure_pivot(sha256)
            related = pivot.get("related_apks") or []
            if related:
                logger.info(
                    "[GraphBuilder] Shared infra: %d related APKs found for %s",
                    len(related), sha256,
                )
                summary["campaign_flags"].append({
                    "reason":        "shared_infrastructure",
                    "related_apks":  [a.get("sha256") for a in related[:10]],
                    "shared_domains": [
                        d["fqdn"] for d in pivot.get("shared_domains", [])[:5]
                    ],
                    "pivot_score":   pivot.get("pivot_score", 0),
                })

        # ── Step 7: Campaign membership ───────────────────────────────────
        campaign_id = analysis_results.get("campaign_id")
        if campaign_id:
            logger.info("[GraphBuilder] Step 7 — Campaign: %s", campaign_id)
            await gs.assign_campaign(self._s, sha256, campaign_id, confidence=1.0)
            summary["edges_written"] += 1

        logger.info(
            "[GraphBuilder] Ingestion complete: %d nodes, %d edges, %d flags | %s",
            summary["nodes_written"], summary["edges_written"],
            len(summary["campaign_flags"]), sha256,
        )
        return summary

    # ======================================================================

    async def find_infrastructure_pivot(self, sha256: str) -> dict[str, Any]:
        """
        Given one APK, find its entire connected fraud infrastructure via
        shared domains and shared signing certificates.

        Cypher — two patterns UNIONed:

          Pattern A (shared domain):
            (a:APK {sha256})-[:CALLS]->(d:Domain)<-[:CALLS]-(other:APK)

          Pattern B (shared certificate):
            (a:APK {sha256})-[:SIGNED_BY]->(c:Certificate)<-[:SIGNED_BY]-(other:APK)

        Returns
        -------
        {
            related_apks:    [{sha256, app_name, risk_score, relation}],
            shared_domains:  [{fqdn, shared_by_count}],
            shared_certs:    [{sha1, subject_cn, signed_apk_count}],
            pivot_score:     int   # sum of connection counts — higher = more suspicious
        }
        """
        # ── Pattern A: shared domains ─────────────────────────────────────
        domain_query = """
        MATCH (a:APK {sha256: $sha256})-[:CALLS]->(d:Domain)<-[:CALLS]-(other:APK)
        WHERE other.sha256 <> $sha256
        WITH d, collect(DISTINCT other) AS others, count(DISTINCT other) AS cnt
        RETURN
            d.fqdn              AS fqdn,
            cnt                 AS shared_by_count,
            [o IN others | o { .sha256, .app_name, .risk_score }] AS other_apks
        ORDER BY cnt DESC
        """

        # ── Pattern B: shared certificate ────────────────────────────────
        cert_query = """
        MATCH (a:APK {sha256: $sha256})-[:SIGNED_BY]->(c:Certificate)<-[:SIGNED_BY]-(other:APK)
        WHERE other.sha256 <> $sha256
        WITH c, collect(DISTINCT other) AS others, count(DISTINCT other) AS cnt
        RETURN
            c.sha1              AS sha1,
            c.subject_cn        AS subject_cn,
            cnt                 AS signed_apk_count,
            [o IN others | o { .sha256, .app_name, .risk_score }] AS other_apks
        ORDER BY cnt DESC
        """

        try:
            domain_rows = await gs._run(self._s, domain_query, sha256=sha256)
            cert_rows   = await gs._run(self._s, cert_query,   sha256=sha256)
        except gs.GraphServiceError as exc:
            logger.error("[GraphBuilder] Pivot query failed: %s", exc)
            return {
                "related_apks":   [],
                "shared_domains": [],
                "shared_certs":   [],
                "pivot_score":    0,
            }

        # Collect unique related APKs across both patterns
        seen_sha256s: set[str] = set()
        related_apks: list[dict[str, Any]] = []

        for row in domain_rows:
            for apk in row.get("other_apks") or []:
                s = apk.get("sha256", "")
                if s and s not in seen_sha256s:
                    seen_sha256s.add(s)
                    related_apks.append({**apk, "relation": "shared_domain"})

        for row in cert_rows:
            for apk in row.get("other_apks") or []:
                s = apk.get("sha256", "")
                if s and s not in seen_sha256s:
                    seen_sha256s.add(s)
                    related_apks.append({**apk, "relation": "shared_certificate"})

        shared_domains = [
            {"fqdn": r["fqdn"], "shared_by_count": r["shared_by_count"]}
            for r in domain_rows
        ]
        shared_certs = [
            {
                "sha1":            r["sha1"],
                "subject_cn":      r.get("subject_cn"),
                "signed_apk_count": r["signed_apk_count"],
            }
            for r in cert_rows
        ]

        # pivot_score = total connection weight (more connections = more suspicious)
        pivot_score = (
            sum(r["shared_by_count"] for r in domain_rows)
            + sum(r["signed_apk_count"] for r in cert_rows) * 2  # cert weight × 2
        )

        # Sort related APKs by risk_score descending
        related_apks.sort(
            key=lambda x: float(x.get("risk_score") or 0),
            reverse=True,
        )

        return {
            "related_apks":   related_apks,
            "shared_domains": shared_domains,
            "shared_certs":   shared_certs,
            "pivot_score":    pivot_score,
        }

    # ======================================================================

    async def get_graph_for_visualization(
        self,
        center_sha256: str,
        hops: int = 3,
    ) -> dict[str, Any]:
        """
        Return graph data in Sigma.js-compatible node/edge format.

        Fetches the subgraph within ``hops`` of ``center_sha256``, converts
        Neo4j nodes/relationships into the Sigma.js schema, and caps at
        ``_MAX_VIZ_NODES`` nodes (highest risk_score prioritised).

        Returns
        -------
        {
            nodes: [{id, label, type, size, color, x, y, attributes}],
            edges: [{id, source, target, label, weight}],
            node_count: int,
            edge_count:  int,
            truncated:   bool,
        }
        """
        try:
            raw = await gs.get_apk_full_graph(self._s, center_sha256, max_hops=hops)
        except gs.GraphServiceError as exc:
            logger.error("[GraphBuilder] Visualization query failed: %s", exc)
            return {"nodes": [], "edges": [], "node_count": 0, "edge_count": 0, "truncated": False}

        if not raw or not raw.get("apk"):
            return {"nodes": [], "edges": [], "node_count": 0, "edge_count": 0, "truncated": False}

        # ── Build node list ───────────────────────────────────────────────
        nodes: list[dict[str, Any]] = []
        node_ids: set[str] = set()

        def _add_node(node_id: str, node_type: str, label: str, props: dict) -> None:
            if node_id in node_ids:
                return
            node_ids.add(node_id)
            risk = float(props.get("risk_score") or 0)
            base_size = _NODE_BASE_SIZE.get(node_type, 8.0)
            size = base_size + (risk / 100.0) * 10 if node_type == "APK" else base_size
            nodes.append({
                "id":         node_id,
                "label":      _truncate(label, 40),
                "type":       node_type,
                "size":       round(size, 1),
                "color":      _NODE_COLORS.get(node_type, "#94a3b8"),
                "x":          round(random.uniform(-500, 500), 2),
                "y":          round(random.uniform(-500, 500), 2),
                "attributes": {k: v for k, v in props.items() if v is not None},
            })

        # Centre APK node
        apk_props = raw["apk"]
        center_id  = _node_id("APK", apk_props.get("sha256", center_sha256))
        _add_node(
            center_id, "APK",
            apk_props.get("app_name") or apk_props.get("package_name") or center_sha256[:12],
            apk_props,
        )

        # Neighbour nodes
        for neighbour in raw.get("nodes") or []:
            labels = neighbour.get("labels") or []
            props  = neighbour.get("properties") or {}
            ntype  = labels[0] if labels else "Unknown"
            nid    = _derive_node_id(ntype, props)
            nlabel = _derive_label(ntype, props)
            if nid:
                _add_node(nid, ntype, nlabel, props)

        # ── Priority-cap at MAX_VIZ_NODES ────────────────────────────────
        truncated = False
        if len(nodes) > _MAX_VIZ_NODES:
            truncated = True
            # Always keep the center
            centre_node = next((n for n in nodes if n["id"] == center_id), None)
            others = [n for n in nodes if n["id"] != center_id]
            # Sort others by risk score descending, then by type priority
            _type_priority = {"Campaign": 0, "APK": 1, "Certificate": 2, "Domain": 3, "Brand": 4, "IPAddress": 5}
            others.sort(
                key=lambda n: (
                    _type_priority.get(n["type"], 9),
                    -float(n["attributes"].get("risk_score") or 0),
                )
            )
            kept = ([centre_node] if centre_node else []) + others[:_MAX_VIZ_NODES - 1]
            nodes = kept
            node_ids = {n["id"] for n in nodes}

        # ── Build edge list ───────────────────────────────────────────────
        edges: list[dict[str, Any]] = []
        edge_ids: set[str] = set()

        for rel in raw.get("relationships") or []:
            rel_type  = rel.get("type", "RELATED")
            rel_props = rel.get("properties") or {}

            # Relationships from get_apk_full_graph don't carry start/end ids
            # directly — we reconstruct from known patterns using props
            # For visualization we rely on the alternative full-edge query below.

        # If the lightweight query returned no edge endpoints, use a richer query
        if not edges:
            edges = await self._fetch_viz_edges(center_sha256, hops, node_ids)

        # Deduplicate edges
        unique_edges: list[dict[str, Any]] = []
        for e in edges:
            key = f"{e['source']}|{e['target']}|{e['label']}"
            if key not in edge_ids:
                edge_ids.add(key)
                unique_edges.append(e)

        return {
            "nodes":       nodes,
            "edges":       unique_edges,
            "node_count":  len(nodes),
            "edge_count":  len(unique_edges),
            "truncated":   truncated,
        }

    # ======================================================================
    # Internal helpers
    # ======================================================================

    async def _fetch_viz_edges(
        self,
        sha256: str,
        hops: int,
        valid_node_ids: set[str],
    ) -> list[dict[str, Any]]:
        """
        Fetch edges for the visualization using a Cypher query that returns
        start/end node identifiers alongside relationship type.
        """
        query = f"""
        MATCH (root:APK {{sha256: $sha256}})
        OPTIONAL MATCH (root)-[r1:SIGNED_BY]->(c:Certificate)
        OPTIONAL MATCH (root)-[r2:CALLS]->(d:Domain)
        OPTIONAL MATCH (d)-[r3:RESOLVES_TO]->(ip:IPAddress)
        OPTIONAL MATCH (root)-[r4:IMPERSONATES]->(b:Brand)
        OPTIONAL MATCH (root)-[r5:MEMBER_OF]->(cam:Campaign)
        RETURN
            root.sha256    AS apk_sha256,
            c.sha1         AS cert_sha1,
            type(r1)       AS rel1,
            d.fqdn         AS domain_fqdn,
            type(r2)       AS rel2,
            ip.address     AS ip_addr,
            type(r3)       AS rel3,
            b.name         AS brand_name,
            type(r4)       AS rel4,  
            cam.label      AS campaign_label,
            type(r5)       AS rel5,
            r4.similarity_score AS sim_score
        """
        edges: list[dict[str, Any]] = []
        edge_counter = 0

        try:
            rows = await gs._run(self._s, query, sha256=sha256)
        except gs.GraphServiceError:
            return edges

        for row in rows:
            src = _node_id("APK", row.get("apk_sha256", sha256))

            # APK → Certificate
            if row.get("cert_sha1") and row.get("rel1"):
                tgt = _node_id("Certificate", row["cert_sha1"])
                if src in valid_node_ids and tgt in valid_node_ids:
                    edges.append(_make_edge(edge_counter, src, tgt, "SIGNED_BY"))
                    edge_counter += 1

            # APK → Domain
            if row.get("domain_fqdn") and row.get("rel2"):
                tgt = _node_id("Domain", row["domain_fqdn"])
                if src in valid_node_ids and tgt in valid_node_ids:
                    edges.append(_make_edge(edge_counter, src, tgt, "CALLS"))
                    edge_counter += 1

            # Domain → IPAddress
            if row.get("domain_fqdn") and row.get("ip_addr") and row.get("rel3"):
                dom_id = _node_id("Domain", row["domain_fqdn"])
                ip_id  = _node_id("IPAddress", row["ip_addr"])
                if dom_id in valid_node_ids and ip_id in valid_node_ids:
                    edges.append(_make_edge(edge_counter, dom_id, ip_id, "RESOLVES_TO"))
                    edge_counter += 1

            # APK → Brand
            if row.get("brand_name") and row.get("rel4"):
                tgt = _node_id("Brand", row["brand_name"])
                if src in valid_node_ids and tgt in valid_node_ids:
                    weight = row.get("sim_score") or 1.0
                    edges.append(_make_edge(edge_counter, src, tgt, "IMPERSONATES", weight=weight))
                    edge_counter += 1

            # APK → Campaign
            if row.get("campaign_label") and row.get("rel5"):
                tgt = _node_id("Campaign", row["campaign_label"])
                if src in valid_node_ids and tgt in valid_node_ids:
                    edges.append(_make_edge(edge_counter, src, tgt, "MEMBER_OF"))
                    edge_counter += 1

        return edges


# ---------------------------------------------------------------------------
# Pure helper functions (module-level)
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _truncate(text: str, max_len: int) -> str:
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


def _node_id(node_type: str, key: str) -> str:
    """Deterministic, stable Sigma node ID."""
    return f"{node_type}:{key}"


def _derive_node_id(node_type: str, props: dict) -> str | None:
    """Extract the natural key for each node type and build its Sigma ID."""
    key_map = {
        "APK":         "sha256",
        "Certificate": "sha1",
        "Domain":      "fqdn",
        "IPAddress":   "address",
        "Campaign":    "label",
        "Brand":       "name",
    }
    key_field = key_map.get(node_type)
    if not key_field:
        return None
    key_val = props.get(key_field)
    return _node_id(node_type, str(key_val)) if key_val else None


def _derive_label(node_type: str, props: dict) -> str:
    """Human-readable label for Sigma nodes."""
    if node_type == "APK":
        return props.get("app_name") or props.get("package_name") or props.get("sha256", "")[:12]
    if node_type == "Certificate":
        cn = props.get("subject_cn")
        return f"Cert: {cn}" if cn else (props.get("sha1") or "")[:16]
    if node_type == "Domain":
        return props.get("fqdn", "")
    if node_type == "IPAddress":
        return props.get("address", "")
    if node_type == "Campaign":
        return f"Campaign: {props.get('label', '')}"
    if node_type == "Brand":
        return props.get("name", "")
    return str(props)


def _make_edge(
    counter: int,
    source: str,
    target: str,
    label: str,
    weight: float = 1.0,
) -> dict[str, Any]:
    return {
        "id":     f"e{counter}",
        "source": source,
        "target": target,
        "label":  label,
        "weight": round(weight, 3),
    }
