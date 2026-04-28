"""
graph_service.py — Neo4j knowledge graph service layer.

All public methods:
  - are async and accept an ``AsyncSession`` as first argument
  - use MERGE (idempotent — safe to call repeatedly)
  - return plain dicts / lists of dicts (JSON-serializable, no Neo4j objects)
  - raise ``GraphServiceError`` on Neo4j errors so callers get a typed exception

Pattern
-------
Every write uses a parameterised Cypher query via ``session.run()``.
Every read uses ``session.run()`` + ``result.data()`` which already returns
a list of plain Python dicts with Neo4j values coerced to Python types.

Datetime handling
-----------------
Neo4j stores datetimes as ``neo4j.time.DateTime``.  The ``_to_dict()`` helper
converts them to ISO-8601 strings so the output is always JSON-safe.
"""

from __future__ import annotations

import logging
import pathlib
from datetime import datetime, timezone
from typing import Any

from neo4j import AsyncSession
from neo4j.exceptions import Neo4jError

logger = logging.getLogger(__name__)

# Path to the constraints file (sibling of this module)
_CONSTRAINTS_FILE = pathlib.Path(__file__).parent / "constraints.cypher"


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------

class GraphServiceError(Exception):
    """Raised when a Neo4j operation fails."""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _coerce(value: Any) -> Any:
    """Recursively coerce Neo4j types to plain Python."""
    # neo4j DateTime / Date / Time → ISO string
    if hasattr(value, "iso_format"):
        return value.iso_format()
    if isinstance(value, dict):
        return {k: _coerce(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_coerce(v) for v in value]
    return value


def _to_dict(record_or_value: Any) -> dict[str, Any]:
    """Convert a single Neo4j Record or a mapping to a plain dict."""
    if hasattr(record_or_value, "data"):          # neo4j.Record
        raw = record_or_value.data()
    elif hasattr(record_or_value, "items"):       # mapping / Node
        raw = dict(record_or_value)
    else:
        raw = record_or_value
    return {k: _coerce(v) for k, v in raw.items()}


def _records_to_dicts(records: list) -> list[dict[str, Any]]:
    return [_to_dict(r) for r in records]


async def _run(
    session: AsyncSession,
    query: str,
    **params: Any,
) -> list[dict[str, Any]]:
    """Execute a Cypher query and return results as plain dicts."""
    try:
        result = await session.run(query, **params)
        records = await result.data()
        return [_coerce(r) for r in records]
    except Neo4jError as exc:
        logger.error("Neo4j error: %s | query: %.200s", exc, query)
        raise GraphServiceError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Schema bootstrap
# ---------------------------------------------------------------------------

async def apply_schema(session: AsyncSession) -> None:
    """
    Apply all UNIQUE constraints and indexes from constraints.cypher.

    Idempotent — uses ``IF NOT EXISTS`` on every statement so it is safe
    to call at every application startup.
    """
    cypher = _CONSTRAINTS_FILE.read_text(encoding="utf-8")
    # Split on semicolons; skip comment-only or blank chunks
    statements = [
        s.strip()
        for s in cypher.split(";")
        if s.strip() and not s.strip().startswith("//")
    ]
    for stmt in statements:
        if stmt:
            await _run(session, stmt)
    logger.info("Neo4j schema applied (%d statements).", len(statements))


# ===========================================================================
# Node upsert methods
# ===========================================================================

async def create_or_update_apk_node(
    session: AsyncSession,
    apk_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE an :APK node on sha256, then SET all supplied properties.

    ``apk_data`` keys mirror the node property schema:
      sha256, package_name, app_name, risk_score, risk_level,
      first_seen, campaign_id   (all optional except sha256)
    """
    query = """
    MERGE (a:APK {sha256: $sha256})
    SET
        a.package_name = coalesce($package_name, a.package_name),
        a.app_name     = coalesce($app_name,     a.app_name),
        a.risk_score   = coalesce($risk_score,   a.risk_score),
        a.risk_level   = coalesce($risk_level,   a.risk_level),
        a.first_seen   = coalesce($first_seen,   a.first_seen, $now),
        a.campaign_id  = coalesce($campaign_id,  a.campaign_id),
        a.updated_at   = $now
    RETURN a { .* } AS apk
    """
    rows = await _run(
        session,
        query,
        sha256=apk_data["sha256"],
        package_name=apk_data.get("package_name"),
        app_name=apk_data.get("app_name"),
        risk_score=apk_data.get("risk_score"),
        risk_level=apk_data.get("risk_level"),
        first_seen=apk_data.get("first_seen"),
        campaign_id=apk_data.get("campaign_id"),
        now=_utcnow_iso(),
    )
    return rows[0]["apk"] if rows else {}


async def create_or_update_certificate_node(
    session: AsyncSession,
    cert_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE a :Certificate node on sha1, then SET all supplied properties.

    ``cert_data`` keys: sha1, subject_cn, is_self_signed,
                        is_known_malicious, apk_count
    """
    query = """
    MERGE (c:Certificate {sha1: $sha1})
    SET
        c.subject_cn         = coalesce($subject_cn,         c.subject_cn),
        c.is_self_signed     = coalesce($is_self_signed,     c.is_self_signed),
        c.is_known_malicious = coalesce($is_known_malicious, c.is_known_malicious, false),
        c.apk_count          = coalesce($apk_count,          c.apk_count, 0),
        c.updated_at         = $now
    RETURN c { .* } AS cert
    """
    rows = await _run(
        session,
        query,
        sha1=cert_data["sha1"],
        subject_cn=cert_data.get("subject_cn"),
        is_self_signed=cert_data.get("is_self_signed"),
        is_known_malicious=cert_data.get("is_known_malicious"),
        apk_count=cert_data.get("apk_count"),
        now=_utcnow_iso(),
    )
    return rows[0]["cert"] if rows else {}


async def create_or_update_domain_node(
    session: AsyncSession,
    domain_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE a :Domain node on fqdn, then SET all supplied properties.

    ``domain_data`` keys: fqdn, registrar, created_date, abuse_score,
                          is_phishing, country_code
    """
    query = """
    MERGE (d:Domain {fqdn: $fqdn})
    SET
        d.registrar     = coalesce($registrar,     d.registrar),
        d.created_date  = coalesce($created_date,  d.created_date),
        d.abuse_score   = coalesce($abuse_score,   d.abuse_score),
        d.is_phishing   = coalesce($is_phishing,   d.is_phishing, false),
        d.country_code  = coalesce($country_code,  d.country_code),
        d.updated_at    = $now
    RETURN d { .* } AS domain
    """
    rows = await _run(
        session,
        query,
        fqdn=domain_data["fqdn"],
        registrar=domain_data.get("registrar"),
        created_date=domain_data.get("created_date"),
        abuse_score=domain_data.get("abuse_score"),
        is_phishing=domain_data.get("is_phishing"),
        country_code=domain_data.get("country_code"),
        now=_utcnow_iso(),
    )
    return rows[0]["domain"] if rows else {}


async def create_or_update_ip_node(
    session: AsyncSession,
    ip_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE an :IPAddress node on address, then SET all supplied properties.

    ``ip_data`` keys: address, asn, asn_org, country_code,
                      abuse_score, is_known_malicious
    """
    query = """
    MERGE (ip:IPAddress {address: $address})
    SET
        ip.asn                = coalesce($asn,                ip.asn),
        ip.asn_org            = coalesce($asn_org,            ip.asn_org),
        ip.country_code       = coalesce($country_code,       ip.country_code),
        ip.abuse_score        = coalesce($abuse_score,        ip.abuse_score),
        ip.is_known_malicious = coalesce($is_known_malicious, ip.is_known_malicious, false),
        ip.updated_at         = $now
    RETURN ip { .* } AS ip
    """
    rows = await _run(
        session,
        query,
        address=ip_data["address"],
        asn=ip_data.get("asn"),
        asn_org=ip_data.get("asn_org"),
        country_code=ip_data.get("country_code"),
        abuse_score=ip_data.get("abuse_score"),
        is_known_malicious=ip_data.get("is_known_malicious"),
        now=_utcnow_iso(),
    )
    return rows[0]["ip"] if rows else {}


async def create_or_update_campaign_node(
    session: AsyncSession,
    campaign_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE a :Campaign node on label, then SET all supplied properties.

    ``campaign_data`` keys: label, targeted_brands (list), apk_count,
                            first_seen, last_seen, status
    """
    query = """
    MERGE (cam:Campaign {label: $label})
    SET
        cam.targeted_brands = coalesce($targeted_brands, cam.targeted_brands, []),
        cam.apk_count       = coalesce($apk_count,       cam.apk_count, 0),
        cam.first_seen      = coalesce($first_seen,      cam.first_seen),
        cam.last_seen       = coalesce($last_seen,       cam.last_seen),
        cam.status          = coalesce($status,          cam.status, 'active'),
        cam.updated_at      = $now
    RETURN cam { .* } AS campaign
    """
    rows = await _run(
        session,
        query,
        label=campaign_data["label"],
        targeted_brands=campaign_data.get("targeted_brands"),
        apk_count=campaign_data.get("apk_count"),
        first_seen=campaign_data.get("first_seen"),
        last_seen=campaign_data.get("last_seen"),
        status=campaign_data.get("status"),
        now=_utcnow_iso(),
    )
    return rows[0]["campaign"] if rows else {}


async def create_or_update_brand_node(
    session: AsyncSession,
    brand_data: dict[str, Any],
) -> dict[str, Any]:
    """
    MERGE a :Brand node on name, then SET all supplied properties.

    ``brand_data`` keys: name, package_name, is_protected
    """
    query = """
    MERGE (b:Brand {name: $name})
    SET
        b.package_name = coalesce($package_name, b.package_name),
        b.is_protected = coalesce($is_protected, b.is_protected, true),
        b.updated_at   = $now
    RETURN b { .* } AS brand
    """
    rows = await _run(
        session,
        query,
        name=brand_data["name"],
        package_name=brand_data.get("package_name"),
        is_protected=brand_data.get("is_protected", True),
        now=_utcnow_iso(),
    )
    return rows[0]["brand"] if rows else {}


# ===========================================================================
# Relationship methods
# ===========================================================================

async def link_apk_to_certificate(
    session: AsyncSession,
    apk_sha256: str,
    cert_sha1: str,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """
    (APK)-[:SIGNED_BY {signed_at}]->(Certificate)

    MERGEs both nodes and the relationship.  ``signed_at`` defaults to now.
    """
    query = """
    MERGE (a:APK {sha256: $sha256})
    MERGE (c:Certificate {sha1: $sha1})
    MERGE (a)-[r:SIGNED_BY]->(c)
    ON CREATE SET r.signed_at = coalesce($signed_at, $now)
    RETURN
        a.sha256  AS apk_sha256,
        c.sha1    AS cert_sha1,
        r.signed_at AS signed_at
    """
    rows = await _run(
        session,
        query,
        sha256=apk_sha256,
        sha1=cert_sha1,
        signed_at=signed_at,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def link_apk_to_domain(
    session: AsyncSession,
    apk_sha256: str,
    domain_fqdn: str,
    call_type: str = "unknown",
    first_seen: str | None = None,
) -> dict[str, Any]:
    """
    (APK)-[:CALLS {call_type, first_seen}]->(Domain)

    ``call_type`` should be one of: c2 | download | phishing | api | unknown
    """
    query = """
    MERGE (a:APK {sha256: $sha256})
    MERGE (d:Domain {fqdn: $fqdn})
    MERGE (a)-[r:CALLS]->(d)
    ON CREATE SET
        r.call_type  = $call_type,
        r.first_seen = coalesce($first_seen, $now)
    ON MATCH SET
        r.call_type  = $call_type
    RETURN
        a.sha256   AS apk_sha256,
        d.fqdn     AS domain_fqdn,
        r.call_type AS call_type,
        r.first_seen AS first_seen
    """
    rows = await _run(
        session,
        query,
        sha256=apk_sha256,
        fqdn=domain_fqdn,
        call_type=call_type,
        first_seen=first_seen,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def link_domain_to_ip(
    session: AsyncSession,
    domain_fqdn: str,
    ip_address: str,
    resolved_at: str | None = None,
) -> dict[str, Any]:
    """
    (Domain)-[:RESOLVES_TO {resolved_at}]->(IPAddress)
    """
    query = """
    MERGE (d:Domain {fqdn: $fqdn})
    MERGE (ip:IPAddress {address: $address})
    MERGE (d)-[r:RESOLVES_TO]->(ip)
    ON CREATE SET r.resolved_at = coalesce($resolved_at, $now)
    RETURN
        d.fqdn       AS domain_fqdn,
        ip.address   AS ip_address,
        r.resolved_at AS resolved_at
    """
    rows = await _run(
        session,
        query,
        fqdn=domain_fqdn,
        address=ip_address,
        resolved_at=resolved_at,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def link_ip_to_domain(
    session: AsyncSession,
    ip_address: str,
    domain_fqdn: str,
    first_seen: str | None = None,
) -> dict[str, Any]:
    """
    (IPAddress)-[:HOSTED_ON {first_seen}]->(Domain)

    Reverse direction from RESOLVES_TO — captures ASN-level hosting topology.
    """
    query = """
    MERGE (ip:IPAddress {address: $address})
    MERGE (d:Domain {fqdn: $fqdn})
    MERGE (ip)-[r:HOSTED_ON]->(d)
    ON CREATE SET r.first_seen = coalesce($first_seen, $now)
    RETURN
        ip.address  AS ip_address,
        d.fqdn      AS domain_fqdn,
        r.first_seen AS first_seen
    """
    rows = await _run(
        session,
        query,
        address=ip_address,
        fqdn=domain_fqdn,
        first_seen=first_seen,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def assign_campaign(
    session: AsyncSession,
    apk_sha256: str,
    campaign_label: str,
    confidence: float = 1.0,
    added_at: str | None = None,
) -> dict[str, Any]:
    """
    (APK)-[:MEMBER_OF {confidence_score, added_at}]->(Campaign)

    Updates confidence_score on repeated calls so the ML re-clustering
    score stays current without creating duplicate edges.
    """
    query = """
    MERGE (a:APK {sha256: $sha256})
    MERGE (cam:Campaign {label: $label})
    MERGE (a)-[r:MEMBER_OF]->(cam)
    ON CREATE SET
        r.confidence_score = $confidence,
        r.added_at         = coalesce($added_at, $now)
    ON MATCH SET
        r.confidence_score = $confidence,
        r.updated_at       = $now
    RETURN
        a.sha256           AS apk_sha256,
        cam.label          AS campaign_label,
        r.confidence_score AS confidence_score,
        r.added_at         AS added_at
    """
    rows = await _run(
        session,
        query,
        sha256=apk_sha256,
        label=campaign_label,
        confidence=confidence,
        added_at=added_at,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def link_apk_to_brand(
    session: AsyncSession,
    apk_sha256: str,
    brand_name: str,
    similarity_score: float,
    method: str = "icon_phash",
) -> dict[str, Any]:
    """
    (APK)-[:IMPERSONATES {similarity_score, method}]->(Brand)
    """
    query = """
    MERGE (a:APK {sha256: $sha256})
    MERGE (b:Brand {name: $brand_name})
    MERGE (a)-[r:IMPERSONATES]->(b)
    ON CREATE SET
        r.similarity_score = $similarity_score,
        r.method           = $method
    ON MATCH SET
        r.similarity_score = $similarity_score,
        r.method           = $method,
        r.updated_at       = $now
    RETURN
        a.sha256           AS apk_sha256,
        b.name             AS brand_name,
        r.similarity_score AS similarity_score,
        r.method           AS method
    """
    rows = await _run(
        session,
        query,
        sha256=apk_sha256,
        brand_name=brand_name,
        similarity_score=similarity_score,
        method=method,
        now=_utcnow_iso(),
    )
    return rows[0] if rows else {}


async def link_campaign_to_brand(
    session: AsyncSession,
    campaign_label: str,
    brand_name: str,
) -> dict[str, Any]:
    """
    (Campaign)-[:TARGETS]->(Brand)
    """
    query = """
    MERGE (cam:Campaign {label: $label})
    MERGE (b:Brand {name: $brand_name})
    MERGE (cam)-[r:TARGETS]->(b)
    RETURN
        cam.label AS campaign_label,
        b.name    AS brand_name
    """
    rows = await _run(
        session,
        query,
        label=campaign_label,
        brand_name=brand_name,
    )
    return rows[0] if rows else {}


# ===========================================================================
# Read / traversal queries
# ===========================================================================

async def get_apk_full_graph(
    session: AsyncSession,
    sha256: str,
    max_hops: int = 3,
) -> dict[str, Any]:
    """
    Return all nodes and relationships within ``max_hops`` of an :APK node.

    Output shape::

        {
            "apk": {...},
            "nodes": [{"labels": [...], "properties": {...}}, ...],
            "relationships": [{"type": "...", "start": ..., "end": ..., "properties": {...}}, ...],
        }

    Uses ``apoc.path.subgraphAll`` when APOC is available; falls back to a
    variable-length Cypher pattern limited to 3 hops.

    Note: the fallback query collects all paths up to ``max_hops`` hops and
    deduplicates nodes/rels in Python — adequate for graphs < 10k nodes.
    """
    # Fallback (no APOC required):
    query = f"""
    MATCH (root:APK {{sha256: $sha256}})
    OPTIONAL MATCH path = (root)-[*1..{max_hops}]-(neighbour)
    WITH root,
         collect(DISTINCT neighbour) AS neighbours,
         collect(DISTINCT relationships(path)) AS rel_lists
    RETURN
        root  {{ .* }}                   AS apk,
        [n IN neighbours | {{
            labels: labels(n),
            properties: n {{ .* }}
        }}]                              AS nodes,
        [rels IN rel_lists, r IN rels | {{
            type:       type(r),
            properties: r {{ .* }}
        }}]                              AS relationships
    """
    rows = await _run(session, query, sha256=sha256)
    if not rows:
        return {"apk": None, "nodes": [], "relationships": []}
    row = rows[0]
    # Flatten and deduplicate relationships (path explosion may repeat them)
    seen_rels: set[str] = set()
    unique_rels = []
    for rel in row.get("relationships", []):
        key = f"{rel.get('type')}|{rel.get('properties', {})}"
        if key not in seen_rels:
            seen_rels.add(key)
            unique_rels.append(rel)
    row["relationships"] = unique_rels
    return row


async def find_shared_infrastructure(
    session: AsyncSession,
    apk_sha256_list: list[str],
) -> dict[str, Any]:
    """
    Find :Domain and :IPAddress nodes shared by ≥2 APKs in the given list.

    Returns::

        {
            "shared_domains": [{"fqdn": ..., "apk_count": ..., "apks": [...]}],
            "shared_ips":     [{"address": ..., "apk_count": ..., "apks": [...]}],
        }

    Useful for correlating unattributed samples to known C2 infrastructure.
    """
    domain_query = """
    UNWIND $sha256_list AS sha256
    MATCH (a:APK {sha256: sha256})-[:CALLS]->(d:Domain)
    WITH d, collect(DISTINCT sha256) AS apks
    WHERE size(apks) >= 2
    RETURN
        d.fqdn        AS fqdn,
        size(apks)    AS apk_count,
        apks          AS apks
    ORDER BY apk_count DESC
    """
    ip_query = """
    UNWIND $sha256_list AS sha256
    MATCH (a:APK {sha256: sha256})-[:CALLS]->(:Domain)-[:RESOLVES_TO]->(ip:IPAddress)
    WITH ip, collect(DISTINCT sha256) AS apks
    WHERE size(apks) >= 2
    RETURN
        ip.address    AS address,
        size(apks)    AS apk_count,
        apks          AS apks
    ORDER BY apk_count DESC
    """
    shared_domains = await _run(session, domain_query, sha256_list=apk_sha256_list)
    shared_ips = await _run(session, ip_query, sha256_list=apk_sha256_list)
    return {
        "shared_domains": shared_domains,
        "shared_ips": shared_ips,
    }


async def get_campaign_subgraph(
    session: AsyncSession,
    campaign_label: str,
) -> dict[str, Any]:
    """
    Return the full subgraph for a campaign:
    member APKs, their certificates, domains, IPs, and targeted brands.

    Output::

        {
            "campaign": {...},
            "apks":         [...],
            "certificates": [...],
            "domains":      [...],
            "ips":          [...],
            "brands":       [...],
        }
    """
    query = """
    MATCH (cam:Campaign {label: $label})
    OPTIONAL MATCH (a:APK)-[:MEMBER_OF]->(cam)
    OPTIONAL MATCH (a)-[:SIGNED_BY]->(c:Certificate)
    OPTIONAL MATCH (a)-[:CALLS]->(d:Domain)
    OPTIONAL MATCH (d)-[:RESOLVES_TO]->(ip:IPAddress)
    OPTIONAL MATCH (cam)-[:TARGETS]->(b:Brand)
    RETURN
        cam  { .* }                          AS campaign,
        collect(DISTINCT a   { .* })         AS apks,
        collect(DISTINCT c   { .* })         AS certificates,
        collect(DISTINCT d   { .* })         AS domains,
        collect(DISTINCT ip  { .* })         AS ips,
        collect(DISTINCT b   { .* })         AS brands
    """
    rows = await _run(session, query, label=campaign_label)
    if not rows:
        return {
            "campaign": None,
            "apks": [], "certificates": [],
            "domains": [], "ips": [], "brands": [],
        }
    return rows[0]


async def find_certificate_siblings(
    session: AsyncSession,
    cert_sha1: str,
) -> list[dict[str, Any]]:
    """
    Return all :APK nodes signed by the same certificate.

    This implements the virtual (Certificate)-[:ALSO_SIGNS]->(APK) relationship
    as a query rather than a stored edge (avoids double-edging with SIGNED_BY).

    Output: list of APK property dicts, ordered by risk_score descending.
    """
    query = """
    MATCH (c:Certificate {sha1: $sha1})<-[:SIGNED_BY]-(a:APK)
    RETURN a { .* } AS apk
    ORDER BY a.risk_score DESC NULLS LAST
    """
    rows = await _run(session, query, sha1=cert_sha1)
    return [r["apk"] for r in rows]


async def get_high_risk_domains(
    session: AsyncSession,
    abuse_threshold: int = 75,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """
    Return top domains by abuse_score above ``abuse_threshold``, with
    the APKs calling them and associated IPs.
    """
    query = """
    MATCH (d:Domain)
    WHERE d.abuse_score >= $threshold
    OPTIONAL MATCH (a:APK)-[:CALLS]->(d)
    OPTIONAL MATCH (d)-[:RESOLVES_TO]->(ip:IPAddress)
    RETURN
        d { .* }                      AS domain,
        collect(DISTINCT a.sha256)    AS apk_sha256s,
        collect(DISTINCT ip.address)  AS ip_addresses
    ORDER BY d.abuse_score DESC
    LIMIT $limit
    """
    return await _run(session, query, threshold=abuse_threshold, limit=limit)


async def find_impersonation_cluster(
    session: AsyncSession,
    brand_name: str,
    min_similarity: float = 0.85,
) -> list[dict[str, Any]]:
    """
    Return all :APK nodes impersonating a given brand above a similarity threshold,
    with their campaign memberships.
    """
    query = """
    MATCH (a:APK)-[r:IMPERSONATES]->(b:Brand {name: $brand_name})
    WHERE r.similarity_score >= $min_similarity
    OPTIONAL MATCH (a)-[m:MEMBER_OF]->(cam:Campaign)
    RETURN
        a { .* }               AS apk,
        r.similarity_score     AS similarity_score,
        r.method               AS method,
        cam.label              AS campaign_label,
        m.confidence_score     AS campaign_confidence
    ORDER BY r.similarity_score DESC
    """
    return await _run(
        session, query,
        brand_name=brand_name,
        min_similarity=min_similarity,
    )
