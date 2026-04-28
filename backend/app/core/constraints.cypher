// =============================================================================
// constraints.cypher — Neo4j schema: UNIQUE constraints and indexes
// =============================================================================
// Run this file once against a fresh Neo4j instance to bootstrap the schema.
//
// Execution options
// -----------------
//   A) Neo4j Browser / Cypher Shell:
//        :source constraints.cypher          (Browser)
//        cypher-shell -f constraints.cypher  (CLI)
//
//   B) Python bootstrap (called from graph_service.apply_schema()):
//        Each statement is separated by a semicolon and executed individually.
//
// Neo4j version compatibility
// ---------------------------
//   * UNIQUE constraints auto-create a backing B-tree index (Neo4j >= 4.x).
//   * RANGE INDEX ON ... is Neo4j 5.x syntax; use CREATE INDEX ON ... for 4.x.
//   * POINT / FULLTEXT indexes added where beneficial for geospatial / text.
//
// Order: constraints before indexes (constraints imply indexes on their key).
// =============================================================================


// ── (:APK) ──────────────────────────────────────────────────────────────────

// Primary deduplication key — sha256 must be globally unique
CREATE CONSTRAINT apk_sha256_unique IF NOT EXISTS
  FOR (a:APK) REQUIRE a.sha256 IS UNIQUE;

// Support package-level grouping queries without full scan
CREATE INDEX apk_package_name_idx IF NOT EXISTS
  FOR (a:APK) ON (a.package_name);

// Dashboard filters: risk level triage queue
CREATE INDEX apk_risk_level_idx IF NOT EXISTS
  FOR (a:APK) ON (a.risk_level);

// Time-range queries: "all APKs seen in last 24 h"
CREATE INDEX apk_first_seen_idx IF NOT EXISTS
  FOR (a:APK) ON (a.first_seen);

// Campaign membership lookup (FK-style traversal alternative)
CREATE INDEX apk_campaign_id_idx IF NOT EXISTS
  FOR (a:APK) ON (a.campaign_id);


// ── (:Certificate) ──────────────────────────────────────────────────────────

// SHA-1 fingerprint is the canonical cert identifier
CREATE CONSTRAINT cert_sha1_unique IF NOT EXISTS
  FOR (c:Certificate) REQUIRE c.sha1 IS UNIQUE;

// Blocklist filter: known-malicious cert fast path
CREATE INDEX cert_is_known_malicious_idx IF NOT EXISTS
  FOR (c:Certificate) ON (c.is_known_malicious);

// Self-signed filter used in risk scoring
CREATE INDEX cert_is_self_signed_idx IF NOT EXISTS
  FOR (c:Certificate) ON (c.is_self_signed);


// ── (:Domain) ───────────────────────────────────────────────────────────────

// FQDN is the natural key for a domain node
CREATE CONSTRAINT domain_fqdn_unique IF NOT EXISTS
  FOR (d:Domain) REQUIRE d.fqdn IS UNIQUE;

// Phishing flag filter for alert generation
CREATE INDEX domain_is_phishing_idx IF NOT EXISTS
  FOR (d:Domain) ON (d.is_phishing);

// Country-code based geo-filtering (sanctions, threat-actor attribution)
CREATE INDEX domain_country_code_idx IF NOT EXISTS
  FOR (d:Domain) ON (d.country_code);

// Abuse score range queries: "domains with score > 80"
CREATE INDEX domain_abuse_score_idx IF NOT EXISTS
  FOR (d:Domain) ON (d.abuse_score);


// ── (:IPAddress) ─────────────────────────────────────────────────────────────

// IP address string is the natural key
CREATE CONSTRAINT ip_address_unique IF NOT EXISTS
  FOR (ip:IPAddress) REQUIRE ip.address IS UNIQUE;

// Blocklist fast-path
CREATE INDEX ip_is_known_malicious_idx IF NOT EXISTS
  FOR (ip:IPAddress) ON (ip.is_known_malicious);

// ASN grouping: "all IPs in ASN 12345"
CREATE INDEX ip_asn_idx IF NOT EXISTS
  FOR (ip:IPAddress) ON (ip.asn);

// Geo-filtering
CREATE INDEX ip_country_code_idx IF NOT EXISTS
  FOR (ip:IPAddress) ON (ip.country_code);


// ── (:Campaign) ──────────────────────────────────────────────────────────────

// label is the analyst-assigned campaign identifier
CREATE CONSTRAINT campaign_label_unique IF NOT EXISTS
  FOR (cam:Campaign) REQUIRE cam.label IS UNIQUE;

// Status filter: active vs dormant campaigns
CREATE INDEX campaign_status_idx IF NOT EXISTS
  FOR (cam:Campaign) ON (cam.status);

// Timeline queries
CREATE INDEX campaign_first_seen_idx IF NOT EXISTS
  FOR (cam:Campaign) ON (cam.first_seen);

CREATE INDEX campaign_last_seen_idx IF NOT EXISTS
  FOR (cam:Campaign) ON (cam.last_seen);


// ── (:Brand) ─────────────────────────────────────────────────────────────────

// Brand name is unique (one node per protected brand)
CREATE CONSTRAINT brand_name_unique IF NOT EXISTS
  FOR (b:Brand) REQUIRE b.name IS UNIQUE;

// Official package name — used for exact impersonation detection
CREATE CONSTRAINT brand_package_name_unique IF NOT EXISTS
  FOR (b:Brand) REQUIRE b.package_name IS UNIQUE;

// Filter by protection status
CREATE INDEX brand_is_protected_idx IF NOT EXISTS
  FOR (b:Brand) ON (b.is_protected);


// ── Relationship property indexes (Neo4j 5.x) ───────────────────────────────
// These allow efficient filtering on relationship properties without
// scanning all relationships of that type.

// APK-[:CALLS]->Domain: filter by call_type (c2, api, download …)
CREATE INDEX apk_calls_call_type_idx IF NOT EXISTS
  FOR ()-[r:CALLS]-() ON (r.call_type);

// APK-[:MEMBER_OF]->Campaign: high-confidence links first
CREATE INDEX apk_member_of_confidence_idx IF NOT EXISTS
  FOR ()-[r:MEMBER_OF]-() ON (r.confidence_score);

// APK-[:IMPERSONATES]->Brand: filter by similarity threshold
CREATE INDEX apk_impersonates_score_idx IF NOT EXISTS
  FOR ()-[r:IMPERSONATES]-() ON (r.similarity_score);
