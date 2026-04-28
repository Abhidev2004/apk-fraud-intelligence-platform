# APK Fraud Intelligence Platform: Complete Build Guide

---

## 🧩 Feature List with Tool Mapping

### Core PS4 Features

| Feature | Tools | Priority |
|---|---|---|
| APK ingestion & static analysis | MobSF REST API, Androguard | P0 |
| Metadata extraction (certs, package names, URLs) | APKLeaks, APKiD, Androguard | P0 |
| Certificate genealogy (same signer = same actor) | Androguard, Neo4j | P0 |
| Infrastructure graph (APK→URL→IP→Domain→WHOIS) | Spiderfoot, AbuseIPDB, Neo4j | P0 |
| Golden Master registry (legit app fingerprints) | Custom DB + SHA256/icon pHash | P0 |
| Brand impersonation detection | pHash/ImageHash, CLIP, Tesseract OCR | P1 |
| APK diff / version evolution tracking | Androguard diffing, custom smali diff | P1 |
| LLM plain-English code explainer | Claude API / local LLM on decompiled smali | P1 |
| Risk scoring per APK | Weighted scoring engine | P0 |

### PS2 Features on Top

| Feature | Tools | Priority |
|---|---|---|
| Campaign clustering (group related APKs) | TLSH + HDBSCAN/DBSCAN, Faiss | P0 |
| Shared infrastructure pivot detection | Neo4j graph queries, NetworkX | P0 |
| Certstream real-time domain monitoring | Certstream Python client | P1 |
| YARA rule matching (known fraud kits) | YARA-Python, custom ruleset | P1 |
| Campaign timeline reconstruction | Neo4j + timestamp metadata | P1 |
| Early alert engine | Rule-based triggers + dashboard alerts | P0 |
| Fraud kit attribution (Drinik, Anatsa etc.) | YARA signatures + smali pattern DB | P2 |

---

## 🏗️ Application Components

```
┌─────────────────────────────────────────────────────────────────┐
│                        FRONTEND DASHBOARD                        │
│  React + Sigma.js (graph) + Recharts (timeline) + TailwindCSS   │
├──────────────┬──────────────┬───────────────┬───────────────────┤
│  APK Upload  │  Campaign    │  Infra Graph  │  Alert Center     │
│  & Status    │  Explorer    │  (Neo4j viz)  │  (live feed)      │
└──────┬───────┴──────┬───────┴───────┬───────┴─────────┬─────────┘
       │              │               │                 │
┌──────▼──────────────▼───────────────▼─────────────────▼─────────┐
│                         BACKEND API (FastAPI)                    │
│   /ingest  /analyze  /cluster  /graph  /alert  /explain          │
└──────┬──────────────┬───────────────┬─────────────────┬─────────┘
       │              │               │                 │
┌──────▼────┐  ┌──────▼──────┐ ┌─────▼──────┐  ┌──────▼──────────┐
│  ANALYSIS │  │  INTEL      │ │  GRAPH DB  │  │  STREAM         │
│  ENGINE   │  │  ENRICHMENT │ │            │  │  MONITOR        │
│           │  │             │ │  Neo4j     │  │                 │
│  MobSF    │  │  IntelOwl   │ │  Nodes:    │  │  Certstream     │
│  APKLeaks │  │  AbuseIPDB  │ │  APK,Cert  │  │  listener       │
│  APKiD    │  │  URLScan    │ │  Domain,IP │  │                 │
│  Androguard│  │  PhishTank  │ │  Campaign  │  │  Telegram       │
│  YARA     │  │  Spiderfoot │ │            │  │  honeypot bot   │
│  pHash    │  │             │ │  Edges:    │  │  (optional)     │
│  CLIP     │  └─────────────┘ │  calls,    │  └─────────────────┘
└───────────┘                  │  signed_by │
                               │  resolves  │
┌──────────────────────────────▼────────────┐
│           ML CLUSTERING ENGINE            │
│   TLSH hashing → Faiss ANN search →       │
│   HDBSCAN clustering → Campaign labels    │
└───────────────────────────────────────────┘
┌──────────────────────────────────────────┐
│              DATA STORES                 │
│  PostgreSQL (APK metadata, alerts)       │
│  Redis (job queue, real-time cache)      │
│  MinIO/S3 (raw APK file storage)         │
│  Neo4j (fraud knowledge graph)           │
└──────────────────────────────────────────┘
```

---

## 🔄 Flow Diagram

```
                        ┌─────────────────────────┐
                        │     INPUT SOURCES        │
                        │                          │
              ┌─────────┤  • Manual APK upload     │
              │         │  • URL/link submission   │
              │         │  • Certstream trigger    │
              │         │  • Telegram honeypot     │
              │         └─────────────────────────┘
              │
              ▼
┌─────────────────────────────┐
│   INGESTION & QUEUE         │  ← Redis job queue
│   SHA256 dedup check        │    skip if already analyzed
│   Store raw APK → MinIO     │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────┐
│              STATIC ANALYSIS PIPELINE               │
│                                                     │
│  1. MobSF → permissions, APIs, hardcoded strings    │
│  2. APKLeaks → extract all embedded URLs/IPs        │
│  3. APKiD → detect packer/obfuscator fingerprint    │
│  4. Androguard → certificate SHA, package name,     │
│                  code feature vector                │
│  5. YARA scan → known fraud kit signatures          │
│  6. pHash icon → compare vs Golden Master DB        │
│  7. CLIP → brand logo recognition in icon           │
│  8. Tesseract → extract text from icon/screenshots  │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│             THREAT INTEL ENRICHMENT                 │
│                                                     │
│  For each extracted URL/domain/IP:                  │
│  → URLScan.io API (screenshot + redirect chain)     │
│  → AbuseIPDB (IP reputation score)                  │
│  → PhishTank (known phishing URL check)             │
│  → Spiderfoot (WHOIS, registrar, linked domains)    │
│  → IntelOwl (aggregate all intel sources)           │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│              NEO4J GRAPH POPULATION                 │
│                                                     │
│  CREATE nodes:                                      │
│    (apk {hash, name, package, risk_score})          │
│    (cert {sha1, issuer, subject})                   │
│    (domain {fqdn, registrar, created_date})         │
│    (ip {address, asn, country})                     │
│    (campaign {id, label, first_seen})               │
│                                                     │
│  CREATE edges:                                      │
│    (apk)-[:SIGNED_BY]->(cert)                       │
│    (apk)-[:CALLS]->(domain)                         │
│    (domain)-[:RESOLVES_TO]->(ip)                    │
│    (cert)-[:ALSO_SIGNS]->(other_apk)                │
│    (apk)-[:MEMBER_OF]->(campaign)                   │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│              ML CAMPAIGN CLUSTERING                 │
│                                                     │
│  1. Compute TLSH hash for each APK                  │
│  2. Build similarity matrix via Faiss               │
│  3. HDBSCAN clustering on similarity scores         │
│  4. Label cluster = "Campaign_[hash_prefix]"        │
│  5. If new APK joins existing cluster → ALERT       │
│  6. If cluster size > threshold → ALERT             │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│                 RISK SCORING ENGINE                 │
│                                                     │
│  Score = weighted sum of:                           │
│  • MobSF severity flags         (0-30 pts)          │
│  • YARA rule hits               (0-25 pts)          │
│  • Brand impersonation detected (0-20 pts)          │
│  • Known malicious infra links  (0-15 pts)          │
│  • Certificate reuse (known bad)(0-10 pts)          │
│                                                     │
│  Score > 70 → HIGH RISK → immediate alert           │
│  Score 40-70 → MEDIUM → watch list                  │
│  Score < 40 → LOW → log only                        │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│              LLM EXPLANATION LAYER                  │
│                                                     │
│  Input: decompiled smali snippets + MobSF flags     │
│  Output: "This APK requests SMS_READ permission     │
│  and sends contents to 45.33.x.x, consistent        │
│  with OTP-harvesting behavior used in Drinik        │
│  campaigns targeting SBI customers."                │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │   DASHBOARD     │
                  │   + ALERTS      │
                  └─────────────────┘
```

---

## 📋 Step-by-Step Implementation Plan

### Phase 0 — Environment Setup (Day 1, ~3 hours)

```bash
# Core services via Docker Compose
services:
  neo4j:        # graph DB
  mobsf:        # APK analysis
  postgres:     # metadata store
  redis:        # job queue
  minio:        # APK file storage
  backend:      # FastAPI app
  frontend:     # React app
  inteliwl:     # threat intel aggregator
```

Install Python deps: `androguard`, `tlsh`, `yara-python`, `imagehash`, `faiss-cpu`, `hdbscan`, `celery`, `neo4j`, `fastapi`

---

### Phase 1 — Ingestion & Storage (Day 1, ~2 hours)

- Build `/api/ingest` endpoint — accepts APK file or URL
- SHA256 dedup: skip if hash already in Postgres
- Store raw APK in MinIO bucket `raw-apks/`
- Push job to Redis/Celery queue
- Return job ID to frontend for polling

---

### Phase 2 — Static Analysis Pipeline (Day 1-2, ~5 hours)

**Step 2a — MobSF integration**
```python
# Submit to MobSF REST API
upload = requests.post(f"{MOBSF_URL}/api/v1/upload", 
                       files={"file": apk_bytes},
                       headers={"Authorization": MOBSF_KEY})
scan = requests.post(f"{MOBSF_URL}/api/v1/scan", 
                     data={"hash": upload.json()["hash"]})
report = requests.get(f"{MOBSF_URL}/api/v1/report_json",
                      params={"hash": upload.json()["hash"]})
```

**Step 2b — Androguard metadata**
```python
from androguard.misc import AnalyzeAPK
a, d, dx = AnalyzeAPK("sample.apk")
cert_sha1 = a.get_certificate_der(a.get_signature_names()[0])
package = a.get_package()
permissions = a.get_permissions()
```

**Step 2c — APKLeaks URL extraction**
```bash
python apkleaks.py -f sample.apk -o output.json
```

**Step 2d — YARA scan**
```python
import yara
rules = yara.compile("rules/fraud_kits.yar")  # your ruleset
matches = rules.match("sample.apk")
```

**Step 2e — Icon brand detection**
```python
import imagehash
from PIL import Image
apk_icon = extract_icon(apk_path)          # from APK resources
icon_hash = imagehash.phash(apk_icon)
# compare against Golden Master DB
for legit_app in golden_master:
    diff = icon_hash - legit_app["phash"]
    if diff < 10:                           # threshold
        flag_brand_impersonation(legit_app["brand"])
```

---

### Phase 3 — Threat Intel Enrichment (Day 2, ~3 hours)

For each domain/IP extracted by APKLeaks:

```python
async def enrich_domain(domain: str):
    # URLScan
    urlscan = requests.post("https://urlscan.io/api/v1/scan/",
                            json={"url": f"https://{domain}"},
                            headers={"API-Key": URLSCAN_KEY})
    
    # AbuseIPDB (for IPs)
    abuse = requests.get("https://api.abuseipdb.com/api/v2/check",
                         params={"ipAddress": ip, "maxAgeInDays": 90},
                         headers={"Key": ABUSEIPDB_KEY})
    
    # PhishTank check
    phishtank = requests.post("https://checkurl.phishtank.com/checkurl/",
                              data={"url": domain, "format": "json"})
    
    return aggregate_scores(urlscan, abuse, phishtank)
```

---

### Phase 4 — Neo4j Graph Building (Day 2, ~3 hours)

```python
from neo4j import GraphDatabase

def build_graph(apk_meta, enrichment):
    with driver.session() as session:
        # Create APK node
        session.run("""
            MERGE (a:APK {sha256: $sha256})
            SET a.package = $package, a.risk = $risk, a.name = $name
        """, **apk_meta)
        
        # Certificate edge
        session.run("""
            MERGE (c:Certificate {sha1: $cert_sha1})
            MERGE (a:APK {sha256: $sha256})
            MERGE (a)-[:SIGNED_BY]->(c)
        """, cert_sha1=apk_meta["cert"], sha256=apk_meta["sha256"])
        
        # Domain edges
        for domain in apk_meta["domains"]:
            session.run("""
                MERGE (d:Domain {fqdn: $fqdn})
                SET d.abuse_score = $score
                MERGE (a:APK {sha256: $sha256})-[:CALLS]->(d)
            """, fqdn=domain, sha256=apk_meta["sha256"],
                 score=enrichment[domain]["abuse_score"])
```

Key Neo4j queries for investigation:
```cypher
// Find all APKs signed by same certificate as a known bad one
MATCH (a:APK {sha256: $known_bad})-[:SIGNED_BY]->(c:Certificate)
      <-[:SIGNED_BY]-(related:APK)
RETURN related

// Find shared C2 infrastructure
MATCH (a1:APK)-[:CALLS]->(d:Domain)<-[:CALLS]-(a2:APK)
WHERE a1 <> a2
RETURN a1, d, a2

// Full fraud ring expansion (2 hops)
MATCH path = (a:APK)-[*..4]-(connected)
WHERE a.sha256 = $seed_hash
RETURN path
```

---

### Phase 5 — ML Campaign Clustering (Day 3, ~4 hours)

```python
import tlsh
import faiss
import hdbscan
import numpy as np

def compute_tlsh(apk_path):
    with open(apk_path, "rb") as f:
        return tlsh.hash(f.read())

def build_similarity_matrix(hashes):
    n = len(hashes)
    matrix = np.zeros((n, n), dtype=np.float32)
    for i in range(n):
        for j in range(i+1, n):
            # TLSH diff score: 0=identical, higher=more different
            score = tlsh.diff(hashes[i], hashes[j])
            matrix[i][j] = matrix[j][i] = score
    return matrix

def cluster_apks(apk_records):
    hashes = [compute_tlsh(r["path"]) for r in apk_records]
    sim_matrix = build_similarity_matrix(hashes)
    
    clusterer = hdbscan.HDBSCAN(
        min_cluster_size=2,
        metric='precomputed'
    )
    labels = clusterer.fit_predict(sim_matrix)
    
    # Write campaign labels back to Neo4j
    for i, record in enumerate(apk_records):
        if labels[i] != -1:  # -1 = noise/unclustered
            assign_campaign(record["sha256"], f"campaign_{labels[i]}")
    
    return labels
```

---

### Phase 6 — Risk Scoring Engine (Day 3, ~2 hours)

```python
def calculate_risk_score(apk_analysis: dict) -> dict:
    score = 0
    reasons = []

    # MobSF severity
    high_issues = len(apk_analysis["mobsf"]["high"])
    score += min(high_issues * 5, 30)
    if high_issues > 0:
        reasons.append(f"{high_issues} high-severity code issues")

    # YARA hits
    if apk_analysis["yara_matches"]:
        score += 25
        reasons.append(f"Matches fraud kit: {apk_analysis['yara_matches'][0]}")

    # Brand impersonation
    if apk_analysis["impersonates"]:
        score += 20
        reasons.append(f"Impersonates: {apk_analysis['impersonates']}")

    # Malicious infra
    malicious_domains = [d for d in apk_analysis["domains"] 
                         if d["abuse_score"] > 50]
    score += min(len(malicious_domains) * 5, 15)

    # Known bad cert
    if apk_analysis["cert_known_malicious"]:
        score += 10
        reasons.append("Certificate previously used in known fraud APK")

    return {
        "score": score,
        "level": "HIGH" if score > 70 else "MEDIUM" if score > 40 else "LOW",
        "reasons": reasons
    }
```

---

### Phase 7 — LLM Explainer (Day 3, ~2 hours)

```python
import anthropic

def explain_apk(apk_sha, mobsf_report, smali_snippets):
    client = anthropic.Anthropic()
    
    prompt = f"""
    You are a mobile malware analyst. Analyze this APK and explain 
    its behavior in plain English for a law enforcement investigator.
    
    Package: {mobsf_report['package_name']}
    Permissions: {mobsf_report['permissions']}
    High severity issues: {mobsf_report['high_issues']}
    Extracted URLs: {mobsf_report['urls']}
    
    Suspicious code snippet:
    {smali_snippets[:2000]}
    
    Explain: what does this app do maliciously, what data does it steal,
    and what fraud campaign pattern does it match?
    Respond in 3-4 sentences, non-technical.
    """
    
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=300,
        messages=[{"role": "user", "content": prompt}]
    )
    return response.content[0].text
```

---

### Phase 8 — Certstream Monitor (Day 4, ~1.5 hours)

```python
import certstream

BANK_KEYWORDS = ["sbi", "hdfc", "icici", "paytm", "phonepe", 
                 "bhim", "upi", "kyc", "neft", "bank-update"]

def cert_callback(message, context):
    if message["message_type"] != "certificate_update":
        return
    
    domains = message["data"]["leaf_cert"]["all_domains"]
    for domain in domains:
        for keyword in BANK_KEYWORDS:
            if keyword in domain.lower():
                # Trigger APK scan pipeline for this domain
                alert_new_suspicious_domain(domain)
                trigger_apk_search_for_domain(domain)
                break

certstream.listen_for_events(cert_callback, 
                              url="wss://certstream.calidog.io/")
```

---

### Phase 9 — Frontend Dashboard (Day 4, ~5 hours)

**Key views to build:**

```
1. APK Upload & Analysis View
   - Drag-drop APK or paste URL
   - Live progress (analysis stages)
   - Risk score gauge + reasons
   - LLM explanation card

2. Infrastructure Graph View (Sigma.js + Neo4j)
   - Color nodes by type (APK=red, Domain=blue, Cert=yellow, IP=green)
   - Click node → expand neighbors
   - "Find related APKs" button triggers Cypher query

3. Campaign Explorer
   - Cards per detected campaign
   - APK count, first/last seen, targeted brands
   - Timeline bar chart per campaign
   - Download IOC list (domains, IPs, hashes)

4. Live Alert Feed
   - Certstream new domain alerts
   - New APK joining existing campaign
   - Risk score threshold breaches

5. Golden Master Management
   - Upload verified app entries
   - View impersonation attempts per brand
```

---

## 🎯 Real Demo Setup (No Fakes)

This is a **controlled red team / blue team** exercise. One machine is the attacker, the other runs your detection platform. Everything detected is genuinely real.

### Attacker Machine Setup

**Step 1 — Get real-world malicious APK samples (legally)**
```
Sources (all legal, for research):
• MalwareBazaar (bazaar.abuse.ch) — free, tagged APK samples
• AndroZoo (androzoo.uni.lu) — request academic access, millions of samples
• Koodous platform — community-flagged Android malware
• VirusTotal Intelligence (if you have access)

Filter for: 
  tag:apk AND tag:banker       ← banking trojans
  tag:apk AND tag:credential   ← credential stealers  
  tag:apk AND tag:india        ← India-targeted if available
```

**Step 2 — Set up a controlled distribution simulation**
```
Attacker machine runs:
1. A simple HTTP file server hosting the APKs
   python3 -m http.server 8888
   
2. A Telegram bot that posts download links to a private test channel
   (your detection platform's honeypot bot watches this channel)
   
3. A mock "phishing domain" using a local /etc/hosts override
   or a free subdomain like  sbi-kyc-update.glitch.me  
   pointing to your HTTP server
```

**Step 3 — Feed multiple APKs in waves**
```
Wave 1: Drop APK_v1 (SBI impersonator)
  → Platform detects, graphs it, scores it HIGH

Wave 2: Drop APK_v2 (same cert, slightly different package name)  
  → Platform clusters it with Wave 1 → Campaign_001 created
  → Certificate genealogy links them immediately

Wave 3: Register a new mock domain via /etc/hosts
  (e.g., sbi-verify-kyc.local)
  → Certstream won't catch local, but show it conceptually
  → APK_v3 calls this new domain
  → Graph shows APK_v1, APK_v2, APK_v3 all linked via shared cert + infra

Wave 4: Drop a "different campaign" APK (HDFC impersonator, different cert)
  → Platform correctly separates into Campaign_002
  → Shows clustering working accurately, not over-grouping
```

### What the Demo Shows Live

```
Demo Narrative Flow:

00:00 — "An analyst receives a tip about a suspicious APK link"
        → Upload APK_v1 manually to platform

00:02 — Analysis completes
        → Risk Score: 87/100 HIGH
        → LLM: "This app impersonates SBI and silently reads SMS..."
        → Infrastructure graph: APK → sbi-kyc.glitch.me → 104.x.x.x

00:04 — "A second APK appears on our Telegram honeypot"
        → APK_v2 auto-ingested
        → Campaign_001 created: 2 APKs, same signing cert
        → Graph expands: cert node connects both APKs

00:06 — "Third variant found on the attacker's file server"
        → APK_v3 uploaded
        → New domain added to graph
        → Campaign_001 now: 3 APKs, 2 domains, 1 cert, 1 IP
        → IOC export button → downloads blocklist CSV

00:08 — "Different fraud group, different bank"
        → APK_v4 (HDFC themed) uploaded
        → Different cert → new Campaign_002
        → Graph clearly shows two separate rings

00:10 — Show the full Neo4j infrastructure graph
        → Two separate fraud rings, visually distinct
        → One shared IP between campaigns → "this is a pivot point"
        → That shared IP node becomes the most critical IOC
```

### Demo Prep Checklist

```
□ Pre-download 4-6 real APK samples from MalwareBazaar
□ Verify MobSF can analyze all of them successfully
□ Pre-run analysis so Neo4j graph is partially seeded
  (don't start from zero in the demo - pre-load 2 APKs)
□ Have the Telegram test channel ready with bot
□ Screenshot the "zero state" dashboard before demo
□ Have IOC export working (CSV download)
□ Prepare the "shared IP pivot" moment - it's the most dramatic reveal
□ Have the LLM explanation pre-generated for the key APK
  (API calls can be slow live)
```

The shared-IP pivot moment — where two seemingly unrelated fraud campaigns are revealed to share a single hosting IP — is your **killer demo moment**. That's a real investigative insight that takes analysts hours to find manually, shown in seconds on your graph.