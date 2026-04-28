"""
graph_router.py — Knowledge-graph traversal endpoints.

Endpoints
---------
GET /api/graph/apk/{sha256}                  — 3-hop subgraph around APK
GET /api/graph/campaign/{campaign_label}     — campaign subgraph
GET /api/graph/pivot/{node_value}            — expand from IP or domain node
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from neo4j import AsyncSession

from app.api.schemas import ApiResponse, GraphResponse, GraphNode, GraphRelationship
from app.core.neo4j_driver import Neo4jDB
from app.services import graph_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/graph", tags=["Graph"])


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
