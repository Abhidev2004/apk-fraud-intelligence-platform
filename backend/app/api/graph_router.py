"""
graph_router.py — Knowledge-graph traversal endpoints.

Endpoints
---------
GET /api/graph/apk/{sha256}                  — 3-hop subgraph around APK
GET /api/graph/campaign/{campaign_label}     — campaign subgraph
GET /api/graph/pivot/{node_value}            — expand from IP or domain node
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, BackgroundTasks
from neo4j import AsyncSession

from app.api.schemas import ApiResponse, GraphResponse, GraphNode, GraphRelationship
from app.core.neo4j_driver import Neo4jDB
from app.services import graph_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/graph", tags=["Graph"])


# ---------------------------------------------------------------------------
# GET /api/graph/overview  — full graph bird's-eye view (all nodes + edges)
# ---------------------------------------------------------------------------

@router.get(
    "/overview",
    response_model=ApiResponse[dict[str, Any]],
    summary="Full graph overview — all nodes and relationships (capped at 500)",
)
async def graph_overview(
    neo4j: Neo4jDB,
    limit: int = Query(default=500, ge=1, le=2000,
                       description="Max nodes to return per label"),
) -> ApiResponse[dict[str, Any]]:
    """
    Returns a bird's-eye view of the entire fraud graph for the Sigma.js
    canvas on the frontend.

    Shape::

        {
            "nodes": [{"id": str, "label": str, "type": str, "properties": {...}}, ...],
            "edges": [{"id": str, "source": str, "target": str, "type": str}, ...],
            "stats": {"apks": int, "certificates": int, "domains": int,
                      "ips": int, "campaigns": int, "brands": int}
        }
    """
    query = f"""
    // Collect all nodes up to the cap
    CALL {{
        MATCH (a:APK)          RETURN 'APK'         AS lbl, a.sha256         AS uid, a {{ .* }} AS props LIMIT {limit}
        UNION ALL
        MATCH (c:Certificate)  RETURN 'Certificate'  AS lbl, c.sha1          AS uid, c {{ .* }} AS props LIMIT {limit}
        UNION ALL
        MATCH (d:Domain)       RETURN 'Domain'       AS lbl, d.fqdn          AS uid, d {{ .* }} AS props LIMIT {limit}
        UNION ALL
        MATCH (ip:IPAddress)   RETURN 'IPAddress'    AS lbl, ip.address      AS uid, ip {{ .* }} AS props LIMIT {limit}
        UNION ALL
        MATCH (cam:Campaign)   RETURN 'Campaign'     AS lbl, cam.label       AS uid, cam {{ .* }} AS props LIMIT {limit}
        UNION ALL
        MATCH (b:Brand)        RETURN 'Brand'        AS lbl, b.name          AS uid, b {{ .* }} AS props LIMIT {limit}
    }}
    RETURN lbl, uid, props
    """

    edge_query = """
    CALL {
        MATCH (a:APK)-[r:SIGNED_BY]->(c:Certificate)
        RETURN a.sha256 AS src, c.sha1 AS tgt, 'SIGNED_BY' AS rel_type

        UNION ALL
        MATCH (a:APK)-[r:CALLS]->(d:Domain)
        RETURN a.sha256 AS src, d.fqdn AS tgt, 'CALLS' AS rel_type

        UNION ALL
        MATCH (d:Domain)-[r:RESOLVES_TO]->(ip:IPAddress)
        RETURN d.fqdn AS src, ip.address AS tgt, 'RESOLVES_TO' AS rel_type

        UNION ALL
        MATCH (a:APK)-[r:MEMBER_OF]->(cam:Campaign)
        RETURN a.sha256 AS src, cam.label AS tgt, 'MEMBER_OF' AS rel_type

        UNION ALL
        MATCH (a:APK)-[r:IMPERSONATES]->(b:Brand)
        RETURN a.sha256 AS src, b.name AS tgt, 'IMPERSONATES' AS rel_type

        UNION ALL
        MATCH (cam:Campaign)-[r:TARGETS]->(b:Brand)
        RETURN cam.label AS src, b.name AS tgt, 'TARGETS' AS rel_type
    }
    RETURN src, tgt, rel_type
    LIMIT 5000
    """

    from app.services.graph_service import _run as _grun  # noqa: PLC0415

    # Run sequentially — Neo4j async sessions are not safe to share concurrently
    node_rows = await _grun(neo4j, query)
    edge_rows = await _grun(neo4j, edge_query)

    # Build node list
    nodes = []
    stats: dict[str, int] = {"apks": 0, "certificates": 0, "domains": 0,
                               "ips": 0, "campaigns": 0, "brands": 0}
    _type_to_stat = {
        "APK": "apks", "Certificate": "certificates", "Domain": "domains",
        "IPAddress": "ips", "Campaign": "campaigns", "Brand": "brands",
    }
    for row in node_rows:
        lbl  = row.get("lbl", "")
        uid  = row.get("uid", "")
        props = row.get("props", {})
        if uid:
            nodes.append({"id": uid, "label": uid, "type": lbl, "properties": props})
            key = _type_to_stat.get(lbl)
            if key:
                stats[key] += 1

    # Build edge list
    edges = []
    for i, row in enumerate(edge_rows):
        src = row.get("src", "")
        tgt = row.get("tgt", "")
        if src and tgt:
            edges.append({"id": f"e{i}", "source": src, "target": tgt,
                          "type": row.get("rel_type", "")})

    return ApiResponse.ok({"nodes": nodes, "edges": edges, "stats": stats})


def _build_graph_response(raw: dict[str, Any], anchor_key: str) -> GraphResponse:
    """Normalise graph_service output into GraphResponse schema."""
    nodes = [
        GraphNode(
            labels=n.get("labels", []),
            properties=n.get("properties", {}),
        )
        for n in (raw.get("nodes") or [])
        if n
    ]
    rels = [
        GraphRelationship(
            type=r.get("type", ""),
            properties=r.get("properties", {}),
        )
        for r in (raw.get("relationships") or [])
        if r
    ]
    return GraphResponse(
        anchor=raw.get(anchor_key) or {},
        nodes=nodes,
        relationships=rels,
    )


# ---------------------------------------------------------------------------
# GET /api/graph/apk/{sha256}
# ---------------------------------------------------------------------------

@router.get(
    "/apk/{sha256}",
    response_model=ApiResponse[GraphResponse],
    summary="3-hop subgraph around an APK node",
)
async def apk_subgraph(
    sha256: str,
    neo4j: Neo4jDB,
    hops: int = Query(default=3, ge=1, le=5),
) -> ApiResponse[GraphResponse]:
    raw = await graph_service.get_apk_full_graph(neo4j, sha256, max_hops=hops)
    if not raw.get("apk"):
        raise HTTPException(status_code=404, detail="APK node not found in graph.")
    return ApiResponse.ok(_build_graph_response(raw, anchor_key="apk"))


# ---------------------------------------------------------------------------
# GET /api/graph/campaign/{campaign_label}
# ---------------------------------------------------------------------------

@router.get(
    "/campaign/{campaign_label}",
    response_model=ApiResponse[dict[str, Any]],
    summary="Full campaign subgraph (APKs, certs, domains, IPs, brands)",
)
async def campaign_subgraph(
    campaign_label: str,
    neo4j: Neo4jDB,
) -> ApiResponse[dict[str, Any]]:
    raw = await graph_service.get_campaign_subgraph(neo4j, campaign_label)
    if not raw.get("campaign"):
        raise HTTPException(status_code=404, detail="Campaign not found in graph.")
    return ApiResponse.ok(raw)


# ---------------------------------------------------------------------------
# GET /api/graph/pivot/{node_value}
# ---------------------------------------------------------------------------

@router.get(
    "/pivot/{node_value}",
    response_model=ApiResponse[dict[str, Any]],
    summary="Expand from an IP address or domain node",
)
async def pivot_node(
    node_value: str,
    neo4j: Neo4jDB,
    node_type: str = Query(default="auto", description="'domain', 'ip', or 'auto'"),
) -> ApiResponse[dict[str, Any]]:
    """
    Pivot from a known infrastructure node.

    - If ``node_type=domain``:  expand from :Domain {fqdn: node_value}
    - If ``node_type=ip``:      expand from :IPAddress {address: node_value}
    - If ``node_type=auto``:    try IP pattern first, then domain

    Returns all APKs, campaigns, and peer domains/IPs reachable within 2 hops.
    """
    # Determine node type
    import re  # noqa: PLC0415
    is_ip = bool(re.match(r"^[\d.:a-fA-F]+$", node_value))

    if node_type == "auto":
        node_type = "ip" if is_ip else "domain"

    if node_type == "ip":
        query = """
        MATCH (ip:IPAddress {address: $val})
        OPTIONAL MATCH (ip)<-[:RESOLVES_TO]-(d:Domain)
        OPTIONAL MATCH (d)<-[:CALLS]-(a:APK)
        OPTIONAL MATCH (a)-[:MEMBER_OF]->(cam:Campaign)
        RETURN
            ip  { .* }                         AS anchor,
            collect(DISTINCT d   { .* })       AS domains,
            collect(DISTINCT a   { .* })       AS apks,
            collect(DISTINCT cam { .* })       AS campaigns
        """
    else:
        query = """
        MATCH (d:Domain {fqdn: $val})
        OPTIONAL MATCH (d)-[:RESOLVES_TO]->(ip:IPAddress)
        OPTIONAL MATCH (d)<-[:CALLS]-(a:APK)
        OPTIONAL MATCH (a)-[:MEMBER_OF]->(cam:Campaign)
        RETURN
            d   { .* }                         AS anchor,
            collect(DISTINCT ip  { .* })       AS ips,
            collect(DISTINCT a   { .* })       AS apks,
            collect(DISTINCT cam { .* })       AS campaigns
        """

    from app.services.graph_service import _run  # noqa: PLC0415
    rows = await _run(neo4j, query, val=node_value)
    if not rows or not rows[0].get("anchor"):
        raise HTTPException(
            status_code=404,
            detail=f"{node_type.capitalize()} node '{node_value}' not found in graph.",
        )
    return ApiResponse.ok(rows[0])

# ---------------------------------------------------------------------------
# POST /api/graph/simulate-campaign
# ---------------------------------------------------------------------------

# App name pool for realistic-looking fake banking/finance campaigns
_SIM_APP_NAMES = [
    "SBI MobileBanking Pro", "HDFC SecureNet", "ICICI Bank iMobile", "Axis Bank Mobile",
    "Paytm Wallet Ultra", "GPay Rewards", "PhonePe Lite", "BHIM UPI Gold",
    "Income Tax Refund 2025", "Aadhaar Card Update", "PAN Card KYC App", "EPFO ePass",
    "CoinDCX Trade Pro", "WazirX Crypto", "Binance India Clone", "Zerodha Kite Fake",
    "Amazon Pay Bonus", "Flipkart SuperCoins", "Myntra Rewards App", "Meesho Seller Pro",
    "mAadhaar Verified", "DigiLocker Clone", "NPS Mobile Clone", "PM Kisan Helper App",
]

_SIM_DOMAIN_TEMPLATES = [
    "kyc-update-{rid}.online", "secure-banking-{rid}.xyz", "verify-account-{rid}.top",
    "upi-bonus-{rid}.cc", "aadhaar-link-{rid}.in", "refund-portal-{rid}.net",
    "login-{rid}.bank-secure.info", "mobile-verify-{rid}.co.in",
]

_SIM_CERT_CNS = [
    "Secure Mobile Services", "Digital Banking Corp", "KYC Verification Pvt Ltd",
    "UPI Payment Gateway", "Trusted Finance Tech", "Mobile Security Solutions",
]


async def _run_simulation() -> None:
    """
    Inject nodes slowly to simulate a real-time fraud campaign.

    Strategy:
    1. Query Neo4j for existing real cert sha1s and domain fqdns.
    2. Create 1 new shared C2 cert + 2 new C2 domains unique to this run.
    3. Inject 15 APKs one-by-one with random names/hashes/risk scores.
    4. All 15 share the same campaign cert (mass-campaign signal).
    5. 40% of APKs also link to a real existing node — cross-cluster detection.
    """
    import random
    import uuid
    from app.services import graph_service
    from app.core.neo4j_driver import get_session

    run_id = uuid.uuid4().hex[:8]  # unique fingerprint per run
    campaign_label = f"simcampaign_{run_id}"

    # Unique C2 infrastructure for this run
    cert_sha1 = uuid.uuid4().hex[:40]
    cert_cn = random.choice(_SIM_CERT_CNS)
    half = len(_SIM_DOMAIN_TEMPLATES) // 2
    domain_c2_1 = random.choice(_SIM_DOMAIN_TEMPLATES[:half]).format(rid=run_id[:4])
    domain_c2_2 = random.choice(_SIM_DOMAIN_TEMPLATES[half:]).format(rid=run_id[:4])

    async with get_session() as session:
        # ── Collect real existing nodes to cross-link ──────────────────────
        real_certs: list[str] = []
        real_domains: list[str] = []
        try:
            cert_rows = await graph_service._run(
                session,
                "MATCH (c:Certificate) WHERE c.sha1 IS NOT NULL RETURN c.sha1 AS sha1 LIMIT 20"
            )
            real_certs = [r["sha1"] for r in cert_rows if r.get("sha1")]
            dom_rows = await graph_service._run(
                session,
                "MATCH (d:Domain) WHERE d.fqdn IS NOT NULL RETURN d.fqdn AS fqdn LIMIT 20"
            )
            real_domains = [r["fqdn"] for r in dom_rows if r.get("fqdn")]
        except Exception:
            pass  # Tolerate empty graph

        # ── Create shared C2 ring for this run ─────────────────────────────
        await graph_service.create_or_update_certificate_node(
            session, {"sha1": cert_sha1, "subject_cn": cert_cn, "is_self_signed": True}
        )
        await graph_service.create_or_update_domain_node(
            session, {"fqdn": domain_c2_1, "is_phishing": True, "abuse_score": random.randint(80, 100)}
        )
        await graph_service.create_or_update_domain_node(
            session, {"fqdn": domain_c2_2, "is_phishing": True, "abuse_score": random.randint(75, 95)}
        )

        # ── Inject 15 APKs one by one ──────────────────────────────────────
        used_names: set[str] = set()
        for i in range(15):
            # Truly unique sha256 per run (UUID-based)
            apk_sha256 = uuid.uuid4().hex + uuid.uuid4().hex[:32]

            # Non-repeating random app name
            available = [n for n in _SIM_APP_NAMES if n not in used_names] or _SIM_APP_NAMES
            app_name = random.choice(available)
            used_names.add(app_name)

            risk_score = random.randint(65, 100)
            risk_level = "CRITICAL" if risk_score >= 85 else "HIGH"

            await graph_service.create_or_update_apk_node(session, {
                "sha256":       apk_sha256,
                "app_name":     app_name,
                "package_name": f"com.fraud.{run_id}.apk{i}",
                "risk_score":   risk_score,
                "risk_level":   risk_level,
                "campaign_id":  campaign_label,
            })

            # All 15 share the campaign cert — detectable mass-campaign signal
            await graph_service.link_apk_to_certificate(session, apk_sha256, cert_sha1)

            # Alternate between the two C2 domains
            c2_domain = domain_c2_1 if i % 2 == 0 else domain_c2_2
            await graph_service.link_apk_to_domain(session, apk_sha256, c2_domain, call_type="c2")

            # 40% chance: cross-link to a real existing node from graph
            if random.random() < 0.4:
                if real_certs:
                    await graph_service.link_apk_to_certificate(
                        session, apk_sha256, random.choice(real_certs)
                    )
                elif real_domains:
                    await graph_service.link_apk_to_domain(
                        session, apk_sha256, random.choice(real_domains), call_type="c2"
                    )

            await graph_service.assign_campaign(session, apk_sha256, campaign_label, confidence=1.0)

            # 1.5s between injections so the frontend graph animates node-by-node
            await asyncio.sleep(1.5)


@router.post(
    "/simulate-campaign",
    response_model=ApiResponse[dict[str, str]],
    summary="Trigger real-time campaign simulation",
)
async def simulate_campaign(background_tasks: BackgroundTasks) -> ApiResponse[dict[str, str]]:
    background_tasks.add_task(_run_simulation)
    return ApiResponse.ok({"status": "Simulation started in background"})
