# Senior CySec Architect's Build Playbook
### APK Fraud Intelligence Platform — Antigravity Prompt Guide

---

## ⚠️ READ THIS FIRST — Architect's Ground Rules

> Before a single line of code: **infrastructure first, features second, UI last.** Every shortcut you take in the data model will cost you 3x later when the graph has 10,000 nodes. I've seen teams rebuild their Neo4j schema 4 times because they rushed. We won't.

**Stack decision (locked, don't debate mid-build):**
- Backend: FastAPI + Celery + Redis
- Storage: PostgreSQL + MinIO + Neo4j
- Analysis: MobSF (Docker) + Androguard + YARA
- ML: TLSH + HDBSCAN + Faiss
- Frontend: React + Vite + Sigma.js + Recharts + TailwindCSS
- Infra: Docker Compose (everything local, no cloud dependency for demo)

---

## 🗂️ Master Build Order

```
STAGE 0 → Docker infrastructure
STAGE 1 → Database schemas & Neo4j model  
STAGE 2 → FastAPI skeleton + job queue
STAGE 3 → MobSF integration
STAGE 4 → Androguard + APKLeaks + APKiD pipeline
STAGE 5 → YARA engine
STAGE 6 → Threat intel enrichment
STAGE 7 → Neo4j graph builder
STAGE 8 → ML clustering engine
STAGE 9 → Risk scoring engine
STAGE 10 → LLM explainer
STAGE 11 → Certstream monitor
STAGE 12 → React frontend (graph + dashboard)
STAGE 13 → IOC export + alerting
STAGE 14 → Demo prep
```

---

## STAGE 0 — Docker Infrastructure

### 🔧 Manual Work First

Create your project folder structure manually:

```
mkdir apk-fraud-platform
cd apk-fraud-platform
mkdir -p backend/app/{api,core,services,models,workers}
mkdir -p backend/app/services/{analysis,graph,ml,intel,scoring}
mkdir -p frontend/src/{components,pages,hooks,utils}
mkdir -p data/{yara_rules,golden_master,sample_apks}
mkdir -p docker/mobsf
touch docker-compose.yml
touch backend/.env
```

---

### 📌 Antigravity Prompt 0.1 — Docker Compose

```
You are a senior DevSecOps engineer. Create a production-ready 
docker-compose.yml for an APK malware analysis platform with 
these services:

1. neo4j:
   - image: neo4j:5.15
   - ports: 7474 (browser), 7687 (bolt)
   - environment: NEO4J_AUTH=neo4j/fraudplatform123
   - volumes: neo4j_data, neo4j_logs
   - health check on bolt port

2. postgres:
   - image: postgres:15
   - database: apkfraud, user: analyst, password: from .env
   - volume: postgres_data
   - health check

3. redis:
   - image: redis:7-alpine
   - port: 6379
   - volume: redis_data

4. minio:
   - image: minio/minio:latest
   - ports: 9000 (API), 9001 (console)
   - environment: MINIO_ROOT_USER, MINIO_ROOT_PASSWORD from .env
   - command: server /data --console-address ":9001"
   - volume: minio_data

5. mobsf:
   - image: opensecurity/mobile-security-framework-mobsf:latest
   - port: 8000
   - volume: mobsf_data
   - depends_on: nothing

6. intelowl:
   - We will NOT run IntelOwl in Docker (too heavy for demo)
   - Comment it out with a note

7. backend:
   - build: ./backend
   - port: 8001
   - env_file: .env
   - volumes: mount ./backend/app and ./data
   - depends_on: postgres, redis, neo4j, minio, mobsf
   - command: uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload

8. celery_worker:
   - same build as backend
   - command: celery -A app.workers.celery_app worker --loglevel=info 
              --concurrency=4 -Q analysis,enrichment,clustering
   - depends_on same as backend

9. celery_beat:
   - same build as backend  
   - command: celery -A app.workers.celery_app beat --loglevel=info
   - for scheduled tasks (certstream check, recluster)

10. frontend:
    - build: ./frontend
    - port: 3000
    - depends_on: backend

Use named volumes for all persistent data.
Include a .env.example file with all required variables.
Include comments explaining each service's role in APK analysis.
```

---

### 📌 Antigravity Prompt 0.2 — Backend Dockerfile

```
Create a Dockerfile for a Python 3.11 FastAPI backend that:

1. Uses python:3.11-slim as base
2. Installs system dependencies:
   - build-essential, libmagic1, default-jdk (needed for APK tools)
   - git, wget, unzip
3. Installs apkleaks via pip
4. Installs apkid via pip  
5. Installs all Python requirements from requirements.txt
6. Creates a requirements.txt with these packages and pinned 
   compatible versions:
   fastapi, uvicorn[standard], celery[redis], 
   androguard==3.3.5, yara-python, tlsh, 
   hdbscan, faiss-cpu, scikit-learn, numpy,
   imagehash, Pillow, pytesseract,
   neo4j, sqlalchemy[asyncio], asyncpg, alembic,
   minio, python-multipart, httpx, anthropic,
   redis, pydantic-settings, python-jose,
   certstream, requests

7. Working directory: /app
8. Non-root user: analyst

Note: androguard 3.3.5 is the most stable for parsing.
Flag any known version conflicts.
```

### 🔧 Manual Work After Prompt 0.2

```bash
# Verify docker-compose before proceeding
docker compose config    # should show no errors
docker compose pull      # pull all images (~10 mins)
docker compose up -d neo4j postgres redis minio
# Wait 30 seconds then verify:
docker compose logs neo4j | grep "Started"
docker compose logs postgres | grep "ready to accept"
# If neo4j fails: check memory, needs at least 2GB free
```

---

## STAGE 1 — Database Schemas

### 📌 Antigravity Prompt 1.1 — PostgreSQL Models

```
You are a senior backend engineer building a security analytics 
platform. Create SQLAlchemy async models for PostgreSQL with 
Alembic migrations for these tables:

Table: apk_samples
  - id: UUID primary key
  - sha256: VARCHAR(64) UNIQUE NOT NULL indexed
  - sha1: VARCHAR(40)
  - md5: VARCHAR(32)
  - file_name: VARCHAR(255)
  - package_name: VARCHAR(255) indexed
  - app_name: VARCHAR(255)
  - version_name: VARCHAR(50)
  - version_code: INTEGER
  - file_size: BIGINT
  - minio_path: VARCHAR(500)
  - analysis_status: ENUM('pending','analyzing','complete','failed')
  - risk_score: FLOAT
  - risk_level: ENUM('LOW','MEDIUM','HIGH','CRITICAL')
  - campaign_id: UUID FK nullable
  - created_at, updated_at: timestamps

Table: certificates
  - id: UUID PK
  - sha1: VARCHAR(40) UNIQUE indexed
  - sha256: VARCHAR(64)
  - subject_cn: VARCHAR(255)
  - issuer_cn: VARCHAR(255)
  - valid_from: TIMESTAMP
  - valid_to: TIMESTAMP
  - is_self_signed: BOOLEAN
  - is_known_malicious: BOOLEAN DEFAULT false
  - first_seen: TIMESTAMP
  - apk_count: INTEGER (denormalized counter)

Table: apk_certificates (join)
  - apk_id: UUID FK
  - cert_id: UUID FK
  - PRIMARY KEY (apk_id, cert_id)

Table: extracted_urls
  - id: UUID PK
  - apk_id: UUID FK
  - url: TEXT
  - domain: VARCHAR(255) indexed
  - ip_address: INET
  - url_type: ENUM('c2','download','phishing','api','unknown')
  - abuse_score: INTEGER
  - is_known_phishing: BOOLEAN
  - virustotal_detections: INTEGER
  - urlscan_uuid: VARCHAR(50)
  - enriched_at: TIMESTAMP

Table: campaigns
  - id: UUID PK
  - label: VARCHAR(100) UNIQUE
  - targeted_brands: JSONB (array of brand names)
  - apk_count: INTEGER
  - first_seen: TIMESTAMP
  - last_seen: TIMESTAMP
  - status: ENUM('active','dormant','disrupted')
  - tlsh_centroid: TEXT (representative hash)
  - summary: TEXT (LLM generated)

Table: risk_factors
  - id: UUID PK
  - apk_id: UUID FK
  - factor_type: VARCHAR(100)
  - description: TEXT
  - score_contribution: FLOAT
  - evidence: JSONB

Table: alerts
  - id: UUID PK
  - alert_type: VARCHAR(100)
  - severity: ENUM('INFO','MEDIUM','HIGH','CRITICAL')
  - title: VARCHAR(255)
  - description: TEXT
  - related_apk_id: UUID nullable FK
  - related_campaign_id: UUID nullable FK
  - is_acknowledged: BOOLEAN DEFAULT false
  - created_at: TIMESTAMP

Table: golden_master
  - id: UUID PK
  - brand_name: VARCHAR(100) indexed
  - package_name: VARCHAR(255) UNIQUE
  - icon_phash: VARCHAR(64)
  - sha256_official: VARCHAR(64)
  - play_store_url: VARCHAR(500)
  - added_at: TIMESTAMP

Include:
- Proper async SQLAlchemy setup with connection pooling
- Alembic init configuration pointing to async engine  
- Base model class with common fields
- All necessary indexes for query performance
- A database.py with get_db() dependency for FastAPI
```

### 📌 Antigravity Prompt 1.2 — Neo4j Schema

```
Create a Neo4j schema definition and Python driver setup for 
a fraud intelligence knowledge graph.

Node labels and their properties:
  (:APK)        sha256, package_name, app_name, risk_score, 
                risk_level, first_seen, campaign_id
  (:Certificate) sha1, subject_cn, is_self_signed, 
                 is_known_malicious, apk_count
  (:Domain)     fqdn, registrar, created_date, 
                abuse_score, is_phishing, country_code
  (:IPAddress)  address, asn, asn_org, country_code, 
                abuse_score, is_known_malicious
  (:Campaign)   label, targeted_brands, apk_count, 
                first_seen, last_seen, status
  (:Brand)      name, package_name, is_protected

Relationship types and their properties:
  (APK)-[:SIGNED_BY {signed_at}]->(Certificate)
  (APK)-[:CALLS {call_type, first_seen}]->(Domain)
  (APK)-[:MEMBER_OF {confidence_score, added_at}]->(Campaign)
  (APK)-[:IMPERSONATES {similarity_score, method}]->(Brand)
  (Domain)-[:RESOLVES_TO {resolved_at}]->(IPAddress)
  (Certificate)-[:ALSO_SIGNS]->(APK)  [virtual, queried not stored]
  (Campaign)-[:TARGETS]->(Brand)
  (IPAddress)-[:HOSTED_ON {first_seen}]->(Domain)

Create:
1. neo4j_driver.py - async driver setup with connection pool
2. constraints.cypher - all UNIQUE constraints and indexes
3. graph_service.py with these methods:
   - create_or_update_apk_node(apk_data)
   - create_or_update_certificate_node(cert_data)  
   - create_or_update_domain_node(domain_data)
   - link_apk_to_certificate(apk_sha256, cert_sha1)
   - link_apk_to_domain(apk_sha256, domain_fqdn, call_type)
   - link_domain_to_ip(domain_fqdn, ip_address)
   - assign_campaign(apk_sha256, campaign_label, confidence)
   - get_apk_full_graph(sha256) - returns all nodes within 3 hops
   - find_shared_infrastructure(apk_sha256_list)
   - get_campaign_subgraph(campaign_label)
   - find_certificate_siblings(cert_sha1) - all APKs sharing cert

All methods should use MERGE not CREATE to be idempotent.
Return dicts, not Neo4j objects, for easy JSON serialization.
```

### 🔧 Manual Work After Stage 1

```bash
# Apply Neo4j constraints
docker compose up -d neo4j
# Wait for neo4j to start, then:
docker compose exec neo4j cypher-shell -u neo4j -p fraudplatform123 \
  -f /constraints.cypher
# You should see "Added X constraints"

# Run Alembic migration
docker compose run --rm backend alembic upgrade head
# Verify tables exist:
docker compose exec postgres psql -U analyst -d apkfraud -c "\dt"
# Should list all 8 tables

# Create MinIO bucket manually
# Open http://localhost:9001 in browser
# Login with your .env credentials
# Create bucket named: raw-apks
# Create bucket named: analysis-reports
# Set raw-apks policy to private
```

---

## STAGE 2 — FastAPI Skeleton + Job Queue

### 📌 Antigravity Prompt 2.1 — FastAPI Application Core

```
Build the FastAPI application core for an APK security analysis 
platform. Create these files:

app/main.py:
- FastAPI app with title "APK Fraud Intelligence Platform"
- CORS middleware allowing localhost:3000
- Include routers for: /api/apk, /api/campaigns, /api/graph, 
  /api/alerts, /api/golden-master
- Startup event: verify DB connection, verify Neo4j connection, 
  verify MobSF reachable, create MinIO buckets if not exist
- Health check endpoint GET /health returning all service statuses
- Request logging middleware

app/core/config.py:
- Pydantic BaseSettings reading from .env:
  DATABASE_URL, NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,
  REDIS_URL, MINIO_ENDPOINT, MINIO_ACCESS_KEY, MINIO_SECRET_KEY,
  MOBSF_URL, MOBSF_API_KEY, ANTHROPIC_API_KEY,
  URLSCAN_API_KEY, ABUSEIPDB_API_KEY,
  RISK_HIGH_THRESHOLD=70, RISK_MEDIUM_THRESHOLD=40

app/api/apk_router.py:
- POST /api/apk/upload 
  accepts: multipart file upload OR JSON body with {url: string}
  validates: file must be .apk, max 100MB
  logic: sha256 check → if exists return existing analysis
         else: store to MinIO → create DB record → 
         enqueue analysis job → return {job_id, apk_id, status}
         
- GET /api/apk/{sha256}/status
  returns job status, progress percentage, current stage

- GET /api/apk/{sha256}/report
  returns full analysis report from DB + risk factors

- GET /api/apk/{sha256}/explain
  triggers LLM explanation if not cached, returns plain English summary

- GET /api/apk/list
  paginated list with filters: risk_level, campaign_id, date_range

app/api/campaigns_router.py:
- GET /api/campaigns - list all campaigns with stats
- GET /api/campaigns/{campaign_id} - full campaign details + APK list
- POST /api/campaigns/recluster - trigger manual reclustering job

app/api/graph_router.py:
- GET /api/graph/apk/{sha256} - subgraph around an APK (3 hops)
- GET /api/graph/campaign/{campaign_label} - campaign subgraph
- GET /api/graph/pivot/{ip_or_domain} - expand from infrastructure node

app/api/alerts_router.py:
- GET /api/alerts - list alerts, filter by severity/acknowledged
- PUT /api/alerts/{id}/acknowledge

Use proper FastAPI response models (Pydantic schemas).
Return consistent {success, data, error} envelope.
Add proper HTTP status codes and error handling.
```

### 📌 Antigravity Prompt 2.2 — Celery Workers

```
Create the Celery worker configuration for async APK analysis jobs.

app/workers/celery_app.py:
- Celery app with Redis broker and backend
- Three queues: 
  "analysis" (high priority, concurrency 2 - CPU heavy)
  "enrichment" (medium, concurrency 4 - network I/O)  
  "clustering" (low, concurrency 1 - runs after batch)
- Task serializer: json
- Result expiry: 24 hours
- Task time limits: analysis=600s, enrichment=120s, clustering=300s

app/workers/tasks.py:
Create these Celery tasks:

1. analyze_apk_task(apk_id: str, minio_path: str)
   Queue: analysis
   Steps with progress updates:
   - 10%: Download APK from MinIO to temp file
   - 20%: Run MobSF analysis, wait for completion
   - 40%: Run Androguard extraction
   - 55%: Run APKLeaks URL extraction  
   - 65%: Run APKiD fingerprinting
   - 75%: Run YARA scan
   - 85%: Run icon pHash + brand check
   - 90%: Enqueue enrichment tasks for each extracted URL
   - 95%: Build Neo4j nodes and edges
   - 98%: Calculate risk score
   - 100%: Update DB status to complete, trigger alert if HIGH risk
   
   Progress stored in Redis as: "progress:{apk_id}" key

2. enrich_domain_task(domain: str, apk_id: str)
   Queue: enrichment
   - Query URLScan.io
   - Query AbuseIPDB for resolved IPs
   - Query PhishTank
   - Update extracted_urls table
   - Update Domain node in Neo4j with scores

3. cluster_campaign_task()
   Queue: clustering
   - Load all APKs with status=complete from DB
   - Run TLSH + HDBSCAN clustering
   - Write campaign assignments to DB and Neo4j
   - Create alerts for new campaigns detected

4. check_certstream_task()
   Queue: enrichment (scheduled every 5 min via beat)
   - Check Redis list "certstream:suspicious_domains"
   - For each domain: create alert, log to DB

Include proper error handling, retry logic (3 retries with backoff),
and task state updates throughout.
Use contextmanager for temp file cleanup.
```

### 🔧 Manual Work After Stage 2

```bash
# Start core services and test
docker compose up -d
docker compose logs backend --tail=50
# Look for: "Application startup complete"
# Look for: "MobSF reachable: True"

# Test health endpoint
curl http://localhost:8001/health
# Should return JSON with all services green

# Test the upload endpoint with a dummy file
echo "test" > /tmp/test.apk
curl -X POST http://localhost:8001/api/apk/upload \
  -F "file=@/tmp/test.apk"
# Should return job_id even if analysis fails (it's not a real APK)

# Open MobSF at http://localhost:8000
# Get the API key from MobSF UI: REST API menu
# Copy it into your .env as MOBSF_API_KEY=
# Restart backend: docker compose restart backend
```

---

## STAGE 3 — MobSF Integration

### 📌 Antigravity Prompt 3.1 — MobSF Service

```
Build a robust MobSF integration service for APK static analysis.
MobSF runs at the URL from config, with REST API auth via header 
"Authorization: {api_key}".

Create app/services/analysis/mobsf_service.py:

class MobSFService:
  
  async def upload_apk(self, apk_bytes: bytes, filename: str) -> str:
    """Upload APK, return MobSF hash"""
    # POST /api/v1/upload
    # Return the hash field from response
    
  async def start_scan(self, mobsf_hash: str) -> dict:
    """Trigger scan, wait for completion by polling"""
    # POST /api/v1/scan
    # Poll GET /api/v1/report_json every 5 seconds
    # Timeout after 300 seconds
    # Return full report dict
    
  async def get_report(self, mobsf_hash: str) -> dict:
    """Get analysis report"""
    # GET /api/v1/report_json?hash={hash}
    
  async def get_scorecard(self, mobsf_hash: str) -> dict:
    """Get security scorecard"""
    # GET /api/v1/scorecard?hash={hash}

  def extract_key_findings(self, report: dict) -> dict:
    """
    Parse MobSF report and extract what we care about.
    Return clean dict with:
    {
      permissions: list of {name, status, description}
      high_severity_issues: list of {title, description, cvss}
      medium_severity_issues: same
      hardcoded_secrets: list of {type, value (truncated), file}
      api_calls: list of sensitive Android API calls used
      receivers: broadcast receivers (SMS, phone state etc.)
      services: background services
      activities: exported activities count
      network_security: cert pinning, cleartext traffic etc.
      tracker_libraries: list of ad/tracking SDKs embedded
      manifest_issues: list of AndroidManifest.xml problems
    }
    Key permissions to flag with HIGH severity:
    READ_SMS, RECEIVE_SMS, SEND_SMS, READ_CONTACTS,
    RECORD_AUDIO, ACCESS_FINE_LOCATION, READ_CALL_LOG,
    BIND_ACCESSIBILITY_SERVICE, PACKAGE_USAGE_STATS
    """
    
  def extract_icon(self, report: dict, apk_path: str) -> Image:
    """Extract app icon from APK for brand comparison"""
    # Use androguard or zipfile to extract res/mipmap*/ic_launcher.png
    # Return PIL Image object

Handle: MobSF timeout, scan failure, report not ready yet.
Add retry with exponential backoff.
Log all API calls with duration for debugging.
```

### 🔧 Manual Work After Stage 3

```bash
# Test MobSF with a real APK manually first
# Download a sample from MalwareBazaar for testing:
# Go to https://bazaar.abuse.ch/browse/tag/apk/
# Download any tagged APK sample
# Upload it manually via MobSF UI at http://localhost:8000
# Verify you get a report - this confirms MobSF works

# Then test via your API:
curl -X POST http://localhost:8001/api/apk/upload \
  -F "file=@/path/to/sample.apk"
# Get the job_id, then poll:
curl http://localhost:8001/api/apk/{sha256}/status
# Wait until status = "complete"
```

---

## STAGE 4 — Androguard + APKLeaks + APKiD

### 📌 Antigravity Prompt 4.1 — Deep Analysis Service

```
Build the deep static analysis service using Androguard, APKLeaks,
and APKiD for a fraud detection platform.

Create app/services/analysis/deep_analysis_service.py:

class DeepAnalysisService:

  def analyze_with_androguard(self, apk_path: str) -> dict:
    """
    Using androguard.misc.AnalyzeAPK, extract:
    
    certificate_info:
      - For each signature: sha1, sha256, subject_dn, issuer_dn,
        valid_from, valid_to, is_self_signed (subject==issuer),
        serial_number
    
    package_metadata:
      - package_name, app_name, version_name, version_code,
        min_sdk, target_sdk, permissions list
    
    code_features (for ML clustering):
      - sorted list of all class names (for structural similarity)
      - sorted list of all method names (top 500)
      - all string constants longer than 8 chars
      - all URLs found in string constants (regex: https?://\S+)
      - all IP addresses in string constants
      - API call frequency map: {api_name: count}
      
    suspicious_patterns:
      - Check for: reflection calls (java.lang.reflect)
      - Dynamic code loading (DexClassLoader, PathClassLoader)
      - Native code (System.loadLibrary calls)
      - Accessibility service implementation
      - Device admin implementation
      - SMS receiver/sender patterns
      - Overlay attack patterns (TYPE_APPLICATION_OVERLAY)
      - Keylogger patterns (getLastKnownLocation, AccessibilityEvent)
    
    Return all as serializable dict (no androguard objects).
    Handle: corrupt APK, encrypted APK (return partial results).
    """

  def run_apkleaks(self, apk_path: str) -> dict:
    """
    Run APKLeaks via subprocess (it's a CLI tool).
    Command: python -m apkleaks -f {apk_path} -o /tmp/{hash}_leaks.json
    Parse output JSON and return:
    {
      urls: [unique list],
      domains: [unique list], 
      emails: [list],
      aws_keys: [list - HIGH SEVERITY if present],
      firebase_urls: [list],
      google_api_keys: [list],
      ip_addresses: [list],
      base64_strings: [list of decoded values if look like URLs/IPs]
    }
    """

  def run_apkid(self, apk_path: str) -> dict:
    """
    Run APKiD to detect:
    - compiler used (dx, d8, dexlib, etc.)
    - packers/protectors (Bangcle, APKProtect, etc.) 
    - obfuscators (ProGuard, DexGuard, Allatori)
    - anti-analysis tricks (anti-debug, anti-vm, anti-disassembly)
    
    Use apkid Python API directly (not CLI).
    Return {compiler, packers, obfuscators, anti_analysis_tricks}
    
    Flag as suspicious if: any packer detected, or 
    anti-vm/anti-debug present (unusual for legitimate apps)
    """

  def compute_tlsh_hash(self, apk_path: str) -> str:
    """Compute TLSH fuzzy hash of APK bytes for clustering"""

  def extract_icon_phash(self, apk_path: str) -> str:
    """
    Extract app icon from APK zip (find largest ic_launcher PNG).
    Compute perceptual hash using imagehash.phash().
    Return hex string of phash.
    Handle: no icon, corrupt icon.
    """

  def run_full_pipeline(self, apk_path: str, sha256: str) -> dict:
    """Orchestrate all above, return merged results dict"""
```

---

## STAGE 5 — YARA Engine

### 📌 Antigravity Prompt 5.1 — YARA Rules + Engine

```
Build a YARA-based fraud kit detection engine.

First, create data/yara_rules/fraud_kits.yar with YARA rules for:

rule Drinik_Indian_Banking_Trojan {
  meta:
    description = "Drinik banking trojan targeting Indian banks"
    severity = "CRITICAL"
    targeted_brands = "SBI, HDFC, ICICI, Axis"
  strings:
    // Add realistic string patterns a banking trojan would have
    // such as references to bank package names, overlay keywords,
    // SMS forwarding patterns, accessibility service strings
  condition:
    // realistic condition based on string combinations
}

rule Generic_SMS_Stealer {
  meta:
    description = "Generic SMS/OTP stealing behavior"
    severity = "HIGH"
  strings:
    // SMS content provider URIs
    // Common OTP-related strings
  condition: ...
}

rule Credential_Overlay_Attack {
  meta:
    description = "Uses overlay windows to steal credentials"
    severity = "HIGH"  
  strings:
    // TYPE_APPLICATION_OVERLAY
    // WindowManager overlay references
  condition: ...
}

rule Fake_KYC_App {
  meta:
    description = "Fake KYC application collecting documents"
    severity = "HIGH"
    targeted_brands = "Generic-Banks, UIDAI"
  strings:
    // KYC, aadhaar, pan_card related strings
    // Camera + upload to remote server patterns
  condition: ...
}

rule Accessibility_Abuse {
  meta:
    description = "Abuses Accessibility Service for data theft"
    severity = "HIGH"
  condition: ...
}

rule Suspicious_Obfuscation {
  meta:
    description = "Heavy obfuscation uncommon in legitimate apps"
    severity = "MEDIUM"
  condition: ...
}

Then create app/services/analysis/yara_service.py:

class YARAService:
  - Load and compile all .yar files from data/yara_rules/ on init
  - scan_apk(apk_path) -> list of {rule_name, description, 
    severity, targeted_brands, matched_strings_count}
  - reload_rules() for hot-reload without restart
  - Add timeout: YARA scan max 60 seconds
  
Note: YARA scans the raw APK bytes AND the extracted smali files 
if available. Scan both and deduplicate results.
```

### 🔧 Manual Work After Stage 5

```
Spend 30 minutes studying real Drinik/Anatsa YARA rules:
- Search GitHub: "Drinik YARA" and "banking trojan YARA rules"
- Good sources: 
  github.com/Neo23x0/signature-base
  github.com/InQuest/yara-rules
  github.com/bartblaze/Yara-rules
  
Copy any India-relevant banking trojan rules into your 
data/yara_rules/ folder. These are real, tested rules.
Don't rely solely on AI-generated YARA - the string patterns
need to match real malware. This manual step is critical.
```

---

## STAGE 6 — Brand Impersonation + Golden Master

### 📌 Antigravity Prompt 6.1 — Brand Detection Service

```
Build a brand impersonation detection service for Indian 
financial apps.

Create app/services/analysis/brand_detection_service.py:

class BrandDetectionService:

  def __init__(self):
    # Load golden master entries from PostgreSQL on init
    # Build in-memory dict: {package_name: {brand, phash, sha256}}
    
  def check_package_name_impersonation(self, package_name: str) -> dict:
    """
    Check if package name impersonates a known brand.
    Examples of impersonation patterns:
    - com.sbi.bank vs com.sbl.bank (typosquat)
    - com.hdfc.mobile vs com.hdfc.mobilel (trailing char)
    - com.phonepe.app vs com.ph0nepe.app (homoglyph)
    
    Method:
    1. Exact match in golden master → legitimate
    2. Fuzzy match using SequenceMatcher ratio > 0.85 → flag
    3. Contains brand keywords (sbi, hdfc, icici, paytm, 
       phonepe, gpay, bhim, upi, neft, npci, uidai, 
       irctc, lic, pnb, bob) → flag if not in golden master
    
    Return: {impersonates: brand_name, confidence: float, 
             method: "typosquat|keyword|homoglyph|package_match"}
    """
    
  def check_icon_impersonation(self, apk_icon_phash: str) -> dict:
    """
    Compare APK icon perceptual hash against golden master.
    Threshold: phash difference < 10 = highly similar
    Threshold: 10-15 = suspicious
    
    Return: {impersonates: brand_name, phash_distance: int, 
             confidence: float}
    """
    
  def check_app_name_impersonation(self, app_name: str) -> dict:
    """
    Check app name for brand impersonation.
    Flag: "SBI Mobile", "HDFC NetBanking", "PhonePe - UPI Pay" 
    if not matching golden master entry for that brand.
    Use fuzzy matching on known legitimate app display names.
    """
    
  def run_full_brand_check(self, package_name, app_name, 
                           icon_phash) -> dict:
    """
    Run all three checks. Return highest confidence result.
    If any check returns confidence > 0.7, flag as impersonation.
    """

Create app/api/golden_master_router.py:
- POST /api/golden-master/add - add verified app entry
- GET /api/golden-master/list - list all verified apps
- POST /api/golden-master/seed - seed with known Indian banking apps

Create a seed function that pre-populates golden master with:
SBI YONO, HDFC MobileBanking, ICICI iMobile, Axis Mobile,
PhonePe, Google Pay (Tez), Paytm, BHIM UPI, Amazon Pay,
NPCI BHIM, Bank of Baroda M-Connect, PNB ONE, Kotak Mobile
(Use real package names - they're public information from Play Store)
```

---

## STAGE 7 — Neo4j Graph Builder

### 📌 Antigravity Prompt 7.1 — Graph Population Orchestrator

```
Build the graph population service that ties all analysis results 
into Neo4j after APK analysis is complete.

Create app/services/graph/graph_builder.py:

class GraphBuilder:

  async def ingest_apk_analysis(self, apk_id: str, 
                                 analysis_results: dict):
    """
    Master function called after all analysis is done.
    Orchestrates all graph operations in the right order.
    
    Step 1: Create APK node with all metadata
    Step 2: Create Certificate node(s), create SIGNED_BY edges
    Step 3: Check if certificate is already in graph
            → if yes, count how many APKs share it
            → if shared cert count > 1, flag for campaign check
    Step 4: For each extracted domain:
            - Create Domain node
            - Create APK -[:CALLS]-> Domain edge
            - Create IPAddress node if IP known
            - Create Domain -[:RESOLVES_TO]-> IPAddress edge
    Step 5: If brand impersonation detected:
            - MERGE Brand node
            - Create APK -[:IMPERSONATES {similarity}]-> Brand
    Step 6: Run shared infrastructure detection:
            - Query: other APKs calling same domains
            - Query: other APKs with same signing cert
            - If found: log as potential campaign members
    """

  async def find_infrastructure_pivot(self, sha256: str) -> dict:
    """
    Given one APK, find entire connected fraud infrastructure.
    
    Cypher pattern:
    MATCH (a:APK {sha256: $sha256})-[:CALLS]->(d:Domain)
    MATCH (other:APK)-[:CALLS]->(d)
    WHERE other.sha256 <> $sha256
    RETURN other, d
    
    UNION
    
    MATCH (a:APK {sha256: $sha256})-[:SIGNED_BY]->(c:Certificate)
    MATCH (c)<-[:SIGNED_BY]-(other:APK)
    WHERE other.sha256 <> $sha256
    RETURN other, c
    
    Return: {
      related_apks: [{sha256, app_name, risk_score}],
      shared_domains: [{fqdn, shared_by_count}],
      shared_certs: [{sha1, signed_apk_count}],
      pivot_score: int  // how connected this APK is
    }
    """

  async def get_graph_for_visualization(self, 
                                         center_sha256: str,
                                         hops: int = 3) -> dict:
    """
    Return graph data in Sigma.js compatible format:
    {
      nodes: [{id, label, type, size, color, 
               x, y (random initial), attributes}],
      edges: [{id, source, target, label, weight}]
    }
    
    Node colors by type:
    APK: #ef4444 (red, size by risk_score)
    Certificate: #f59e0b (amber)
    Domain: #3b82f6 (blue)
    IPAddress: #10b981 (green)
    Campaign: #8b5cf6 (purple, large)
    Brand: #ec4899 (pink)
    
    Include node count and edge count in response.
    Cap at 200 nodes for performance (take highest risk ones).
    """
```

---

## STAGE 8 — ML Clustering Engine

### 📌 Antigravity Prompt 8.1 — Campaign Clustering

```
Build the ML-based campaign clustering system using TLSH and HDBSCAN.

Create app/services/ml/clustering_service.py:

class CampaignClusteringService:

  def compute_tlsh_matrix(self, apk_records: list) -> np.ndarray:
    """
    Input: list of {sha256, tlsh_hash, minio_path}
    
    Compute pairwise TLSH distance matrix.
    tlsh.diff(hash1, hash2) returns int (0=identical, 300+=very different)
    Normalize to 0-1 range (divide by 300, cap at 1.0).
    
    For large datasets (>500 APKs): use Faiss for approximate 
    nearest neighbor instead of full matrix.
    Return: numpy float32 matrix of shape (n, n)
    """

  def run_hdbscan(self, distance_matrix: np.ndarray) -> np.ndarray:
    """
    Run HDBSCAN with:
    - min_cluster_size=2 (even 2 similar APKs = a campaign)
    - min_samples=1
    - metric='precomputed'
    - cluster_selection_method='eom'
    
    Return: array of cluster labels (-1 = noise/unclustered)
    """
    
  def compute_code_feature_similarity(self, 
                                       apk_records: list) -> np.ndarray:
    """
    Secondary clustering signal using code features from Androguard.
    
    For each APK, build feature vector from:
    - TF-IDF of class names (top 200 features)
    - Permission bitmap (30 common dangerous permissions)
    - API call frequency vector (top 50 sensitive APIs)
    
    Use cosine similarity matrix.
    Combine with TLSH matrix: 0.6*tlsh + 0.4*code_features
    """

  async def run_full_clustering(self) -> dict:
    """
    Main entry point for cluster_campaign_task.
    
    1. Load all complete APKs from PostgreSQL
    2. If < 2 APKs: return (nothing to cluster)
    3. Compute combined similarity matrix
    4. Run HDBSCAN
    5. For each cluster:
       - Check if it matches existing campaign (by member APKs)
       - If new: create Campaign record in PostgreSQL + Neo4j
       - If existing: update last_seen, add new members
       - If cluster grew (new APK joined): create ALERT
    6. Return: {new_campaigns, updated_campaigns, alerts_created}
    
    Store cluster centroid as the TLSH hash of the APK 
    closest to cluster center (min avg distance to others).
    """

  def explain_cluster(self, apk_sha256_list: list) -> str:
    """
    Given APKs in a cluster, explain why they're related:
    - Same signing cert? → "Shared developer certificate"
    - Same C2 domains? → "Shared command-and-control infrastructure"  
    - Similar code? → "High code reuse (TLSH similarity: X%)"
    - Same targeted brands? → "Same brand impersonation targets"
    Return human-readable string explanation.
    """
```

---

## STAGE 9 — Risk Scoring Engine

### 📌 Antigravity Prompt 9.1 — Scoring Engine

```
Build a transparent, explainable risk scoring engine.

Create app/services/scoring/risk_engine.py:

SCORING_WEIGHTS = {
    # Each entry: (max_points, factor_description)
    "dangerous_permissions_count":  (15, "Dangerous permission abuse"),
    "sms_read_write":               (10, "SMS access (OTP theft risk)"),
    "accessibility_service":        (10, "Accessibility service abuse"),
    "overlay_attack":               (10, "Screen overlay capability"),
    "dynamic_code_loading":         (8,  "Runtime code loading"),
    "packer_detected":              (5,  "APK obfuscation/packing"),
    "anti_analysis":                (5,  "Anti-analysis techniques"),
    "yara_critical_hit":            (25, "Known malware family signature"),
    "yara_high_hit":                (15, "High-risk behavioral pattern"),
    "brand_impersonation_high":     (20, "High confidence brand impersonation"),
    "brand_impersonation_medium":   (10, "Possible brand impersonation"),
    "malicious_domain_linked":      (15, "Connects to known malicious domain"),
    "high_abuse_ip":                (10, "Communicates with high-abuse IP"),
    "known_phishing_url":           (15, "Contains known phishing URL"),
    "known_bad_certificate":        (10, "Signed by previously-flagged cert"),
    "shared_cert_with_malicious":   (8,  "Certificate shared with known malware"),
    "self_signed_cert":             (3,  "Self-signed certificate"),
    "hardcoded_credentials":        (8,  "Hardcoded API keys or secrets"),
    "targets_financial_apps":       (5,  "References financial app package names"),
    "excessive_trackers":           (3,  "Excessive tracking/ad SDKs"),
}

class RiskScoringEngine:

  def calculate_score(self, analysis_results: dict) -> dict:
    """
    Walk through all analysis results and apply scoring weights.
    
    Rules:
    - Score is additive but capped at 100
    - Each contributing factor stored as RiskFactor DB record
    - Minimum floor of 10 for any APK analyzed  
    - YARA critical hit alone puts APK at minimum 50
    - Brand impersonation + any malicious infra = minimum 70
    
    Return: {
      total_score: int,
      risk_level: str,
      factors: [{type, description, points, evidence}],
      summary: str  // one-line summary for dashboard
    }
    """
  
  def get_top_reasons(self, factors: list, top_n: int = 3) -> list:
    """Return top N risk factors sorted by score contribution"""
    
  def generate_one_liner(self, score: int, factors: list, 
                          app_name: str) -> str:
    """
    Generate analyst-friendly one-liner:
    "HIGH RISK: SBI YONO impersonator with SMS theft capability 
     connecting to known phishing infrastructure (Score: 87/100)"
    """
```

---

## STAGE 10 — LLM Explainer

### 📌 Antigravity Prompt 10.1 — Claude Integration

```
Build the LLM-powered explanation service using the Anthropic API.

Create app/services/analysis/llm_explainer.py:

class LLMExplainerService:

  def __init__(self):
    self.client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
    self.model = "claude-sonnet-4-20250514"
    
  async def generate_apk_explanation(self, 
                                      apk_data: dict,
                                      analysis: dict,
                                      audience: str = "investigator"
                                      ) -> str:
    """
    Generate plain-English APK behavior explanation.
    
    audience options:
    - "investigator": law enforcement/analyst language
    - "technical": security engineer detail level
    - "user": end user warning language
    
    Build prompt with:
    - App name, package, claimed purpose
    - Top 5 dangerous permissions with explanations
    - Suspicious behaviors found by Androguard
    - YARA matches
    - Brand impersonation details
    - C2 domains/IPs
    - Risk score and level
    - Small smali snippet if truly suspicious (max 500 chars)
    
    For "investigator" prompt template:
    "You are a senior mobile malware analyst writing a brief for 
     law enforcement. Analyze this Android APK and write a 3-4 
     sentence non-technical explanation of: what it does, what 
     data it steals, who it targets, and how it might be used in 
     financial fraud. Be specific and factual, avoid speculation.
     If it matches a known fraud campaign pattern, name it."
     
    Cache result in Redis for 24 hours: "explain:{sha256}:{audience}"
    Max tokens: 400
    Temperature: 0.2 (factual, not creative)
    """

  async def generate_campaign_summary(self, 
                                       campaign_data: dict,
                                       apk_summaries: list) -> str:
    """
    Generate campaign-level narrative for investigators.
    Input: campaign stats + list of individual APK summaries
    Output: Paragraph describing the campaign, its scale, 
            targets, methods, and recommended response actions.
    """
    
  async def explain_graph_path(self, path_data: dict) -> str:
    """
    Explain a Neo4j path in plain English.
    E.g.: APK_A → [CALLS] → domain.xyz → [RESOLVES_TO] → 45.x.x.x
              ↑ same IP ↑
          APK_B → [CALLS] → otherdomain.abc
    
    Explanation: "APK_A and APK_B appear unrelated but share the 
    same server (45.x.x.x), suggesting they're part of the same 
    fraud operation."
    """
```

---

## STAGE 11 — Certstream Monitor

### 📌 Antigravity Prompt 11.1 — Real-Time Domain Monitor

```
Build the Certstream monitoring service for early fraud detection.

Create app/services/intel/certstream_monitor.py:

FINANCIAL_KEYWORDS = [
    # Major Indian banks and payment apps
    "sbi", "statebank", "hdfc", "icici", "axisbank", "axis-bank",
    "kotakbank", "kotak-bank", "yesbank", "yes-bank", "pnb", 
    "bankofbaroda", "bob-bank", "canarabank", "unionbank",
    "paytm", "phonepe", "phone-pe", "googlepay", "gpay",
    "amazonpay", "amazon-pay", "bhim", "upi-pay", "npci",
    "uidai", "aadhaar", "aadhar", "kyc-verify", "ekyc",
    "netbanking", "net-banking", "mobilebanking", "ibanking",
    "neft-transfer", "imps-transfer", "bank-update", "bank-verify",
    "account-verify", "card-update", "pin-reset"
]

# Patterns that increase suspicion further
SUSPICIOUS_SUFFIXES = [
    "-kyc", "-update", "-verify", "-secure", "-official",
    "-login", "-portal", "-app", "-mobile", "-online"
]

class CertstreamMonitor:

  def start_monitoring(self):
    """
    Connect to wss://certstream.calidog.io/ using certstream library.
    For each certificate:
    1. Extract all SANs (Subject Alternative Names)
    2. For each domain: check against FINANCIAL_KEYWORDS
    3. If keyword match AND suspicious suffix: HIGH alert
    4. If keyword match only: MEDIUM alert
    5. Push to Redis list: "certstream:alerts" 
       with TTL 24 hours
    6. Also store in PostgreSQL alerts table
    
    Run in separate thread/process (not blocking).
    Reconnect on disconnect with backoff.
    Rate limit: max 100 alerts per hour to avoid noise.
    """
    
  def analyze_domain_suspiciousness(self, domain: str) -> dict:
    """
    Score a domain for financial phishing likelihood:
    - Contains financial keyword: +30
    - Contains suspicious suffix: +20  
    - Domain < 30 days old (check via WHOIS): +25
    - Uses free TLS (Let's Encrypt): +10
    - Is subdomain of known good domain: -50 (e.g. sbi.co.in)
    - TLD is .in, .com, .net: neutral
    - TLD is unusual (.xyz, .top, .click, .tk): +15
    
    Return: {score, reasons, recommended_action}
    """

Create a background startup task in FastAPI that launches 
the certstream monitor in a thread when app starts.
Make it fault-tolerant: if certstream is down, retry every 60s.
```

---

## STAGE 12 — React Frontend

### 📌 Antigravity Prompt 12.1 — Frontend Foundation

```
Create a React + Vite + TailwindCSS frontend for a security 
analyst dashboard. Dark theme only (security tools are always dark).

Project structure:
src/
  components/
    layout/    Sidebar, TopBar, Layout
    ui/        Card, Badge, Alert, Button, Modal, Spinner
    graph/     FraudGraph (Sigma.js wrapper)
    apk/       APKUploader, APKCard, AnalysisProgress
    campaign/  CampaignCard, CampaignTimeline
    alerts/    AlertFeed, AlertBadge
  pages/
    Dashboard.jsx    (overview stats + recent alerts)
    AnalyzePage.jsx  (upload + results)
    CampaignsPage.jsx
    GraphPage.jsx
    AlertsPage.jsx
    GoldenMasterPage.jsx
  hooks/
    useAPKAnalysis.js  (polling for job status)
    useWebSocket.js    (live alerts)
    useGraph.js        (graph data fetching)
  utils/
    api.js     (axios instance pointing to :8001)
    colors.js  (risk level colors, node type colors)

Design system:
- Background: #0f1117 (near black)
- Surface: #1a1f2e 
- Surface elevated: #242937
- Border: #2d3348
- Primary accent: #6366f1 (indigo)
- Danger: #ef4444 (red)
- Warning: #f59e0b (amber)
- Success: #10b981 (green)
- Text primary: #f1f5f9
- Text muted: #64748b
- Font: Inter or JetBrains Mono for data

Sidebar items with icons:
🏠 Dashboard
🔍 Analyze APK  
📊 Campaigns
🕸️ Fraud Graph
🔔 Alerts
🛡️ Golden Master
⚙️ Settings

Build the Layout, Sidebar, and Dashboard page first.
Dashboard shows:
- 4 stat cards: Total APKs analyzed, High Risk APKs, 
  Active Campaigns, Alerts Today
- Recent alerts list (last 10)
- Risk distribution donut chart (Recharts)
- Campaign activity timeline (last 7 days bar chart)
```

### 📌 Antigravity Prompt 12.2 — APK Analysis UI

```
Build the APK Analysis page for the fraud detection dashboard.

AnalyzePage.jsx features:

1. Upload Zone:
   - Drag and drop area for .apk files
   - OR URL input field for APK download links
   - Show file name and size after selection
   - Validate .apk extension before upload
   - "Analyze" button triggers POST /api/apk/upload

2. Analysis Progress Component:
   After upload, show live progress:
   Stages (with icons and completion states):
   [✓] File stored securely
   [⟳] MobSF static analysis... (spinner while running)
   [ ] Deep code analysis
   [ ] Threat intelligence enrichment
   [ ] Brand impersonation check
   [ ] Building knowledge graph
   [ ] Risk scoring
   [ ] Generating AI explanation
   
   Poll GET /api/apk/{sha256}/status every 3 seconds.
   Animate stage completion with a green checkmark.

3. Results Panel (shown after completion):
   
   TOP SECTION: Risk Score Gauge
   - Large circular gauge (0-100)
   - Color: green/amber/red based on level
   - Animated fill on load
   - Risk level badge (LOW/MEDIUM/HIGH/CRITICAL)
   
   AI EXPLANATION CARD:
   - Icon: 🤖
   - Heading: "AI Analysis"  
   - Body: LLM explanation text
   - 3 audience toggle buttons: Investigator / Technical / User
   - Clicking toggle fetches different explanation variant
   
   RISK FACTORS LIST:
   - Each factor: icon, description, point contribution bar
   - Sorted by contribution descending
   - Color coded by severity
   
   BRAND IMPERSONATION ALERT:
   - If detected: red banner with impersonated brand name
   - Side by side icon comparison (legitimate vs suspect)
   
   TECHNICAL DETAILS TABS:
   Tab 1: Permissions (categorized, dangerous ones highlighted red)
   Tab 2: Extracted URLs/Domains (table with abuse scores)
   Tab 3: YARA Matches (rule name, severity, description)
   Tab 4: Certificate Info (issuer, validity, self-signed warning)
   Tab 5: Code Insights (APKiD results, suspicious patterns)
   
   RELATED APKs SECTION:
   - "Found X related APKs sharing same certificate/infrastructure"
   - Mini cards for each related APK with risk score
   - "View in Fraud Graph" button → navigates to GraphPage
```

### 📌 Antigravity Prompt 12.3 — Fraud Graph Visualization

```
Build the interactive fraud infrastructure graph visualization 
using Sigma.js and graphology.

Install: 
npm install sigma graphology graphology-layout-forceatlas2 
          graphology-layout @react-sigma/core

Create components/graph/FraudGraph.jsx:

Props: { center_sha256?: string, campaign_label?: string, 
         full_graph?: boolean }

Features:

1. Graph Rendering:
   - Use Sigma.js with ForceAtlas2 layout (runs for 2 seconds on load)
   - Node sizing: 
     APK: size 12-25 based on risk_score
     Campaign: size 30 (largest, always visible)
     Certificate: size 15
     Domain: size 12
     IPAddress: size 10
     Brand: size 20
   - Node colors per type (use the colors defined earlier)
   - Edge thickness based on relationship strength
   - Labels shown on hover only (too cluttered otherwise)

2. Interactions:
   - Click APK node → show APK detail panel (slide-in from right)
     containing: app name, risk score, AI explanation snippet,
     "Open Full Report" button
   - Click Domain node → show domain panel:
     WHOIS info, abuse score, linked APKs count
   - Click Campaign node → highlight all member APKs
   - Right-click node → "Expand connections" (fetch more hops)
   - Double-click empty space → reset to overview
   - Scroll to zoom, drag to pan

3. Controls Panel (top-left overlay):
   - Filter by: risk level (checkboxes)
   - Filter by: node type (checkboxes)
   - "Find shortest path" between two selected nodes
   - "Highlight campaign members" dropdown
   - Reset layout button
   - Export graph as PNG button

4. Stats overlay (top-right):
   Show: X nodes, Y edges, Z campaigns, W high-risk APKs

5. Legend (bottom-left):
   Color-coded node type legend

Fetch graph data from GET /api/graph/apk/{sha256} or 
GET /api/graph/campaign/{label} based on props.
Show loading spinner while fetching (graph can be large).
Handle empty graph state gracefully.
```

### 📌 Antigravity Prompt 12.4 — Alerts + Campaigns UI

```
Build two more pages for the fraud intelligence dashboard.

AlertsPage.jsx:
- Header with unread count badge
- Filter bar: All / CRITICAL / HIGH / MEDIUM / INFO | 
              Unacknowledged only toggle
- Alert list items showing:
  - Severity badge (colored)
  - Alert type icon (🆕 new campaign, 🔗 new APK in campaign, 
    🌐 suspicious domain, 📜 cert reuse, ⚠️ brand impersonation)
  - Title and description
  - Timestamp (relative: "3 mins ago")
  - "View details" → link to relevant APK or campaign
  - "Acknowledge" button (marks as read)
- Auto-refresh every 30 seconds
- WebSocket connection for instant new alerts (badge pulse animation)

CampaignsPage.jsx:
- Campaign cards grid layout
- Each card shows:
  - Campaign ID / label
  - Status badge: ACTIVE (red pulse) / DORMANT / DISRUPTED
  - Stats: APK count, targeted brands (as logos/icons), 
    first seen → last seen date range
  - Cluster similarity score
  - "Why clustered?" explanation (from explain_cluster())
  - Mini sparkline of APK discovery over time (Recharts)
  - "View Infrastructure Graph" button
  - "Export IOCs" button → downloads .csv with all hashes, 
    domains, IPs, certs for this campaign

Campaign Detail Modal (opens on card click):
  - Timeline visualization: horizontal timeline of APK submissions
  - All APKs in this campaign as mini cards
  - All shared infrastructure (domains, IPs, certs) as tables
  - LLM campaign summary paragraph
  - Action buttons: Export IOCs, Report to CERT-In, Mark Disrupted
```

### 🔧 Manual Work After Stage 12

```
1. npm install all dependencies in frontend/
2. Verify Sigma.js renders at http://localhost:3000
3. Check all API calls work with the backend:
   - Open browser dev tools → Network tab
   - Upload a test APK
   - Watch the 8 analysis stages complete
   - Verify graph populates in GraphPage
   
4. If ForceAtlas2 crashes browser: add node limit (max 150)
   and reduce ForceAtlas2 iterations from default to 100.
   Large graphs will freeze the browser without this.

5. Test WebSocket alerts by manually inserting an alert:
   curl -X POST http://localhost:8001/api/alerts/test \
     -H "Content-Type: application/json" \
     -d '{"type":"test","severity":"HIGH","title":"Test Alert"}'
```

---

## STAGE 13 — IOC Export + Alert Integrations

### 📌 Antigravity Prompt 13.1 — IOC Export Engine

```
Build the IOC (Indicators of Compromise) export system.

Create app/services/export/ioc_exporter.py:

class IOCExporter:

  async def export_campaign_iocs(self, campaign_id: str, 
                                  format: str = "csv") -> bytes:
    """
    Collect all IOCs for a campaign:
    - APK hashes (sha256, sha1, md5, tlsh)
    - C2 domains and IPs
    - Signing certificate sha1s
    - Package names
    - Targeted brand list
    
    Formats supported:
    - CSV: flat table, one IOC per row with type column
    - STIX2: proper threat intel format (use stix2 library)
    - Plain text: one IOC per line (for firewall blocklist)
    - JSON: structured for ingestion into SIEM
    
    CSV format columns:
    ioc_type, value, confidence, first_seen, last_seen, 
    campaign, description, tlp_level
    
    Add TLP:AMBER header comment in all exports.
    """
    
  async def export_apk_iocs(self, sha256: str) -> bytes:
    """Single APK IOC export"""

Add export endpoints to campaigns router:
GET /api/campaigns/{id}/export?format=csv|stix2|txt|json
GET /api/apk/{sha256}/export?format=csv|json

Also create:
GET /api/campaigns/{id}/report
  Returns a formatted PDF-style HTML report with:
  - Campaign summary
  - All IOCs
  - Infrastructure graph screenshot (placeholder for now)
  - Timeline
  - Recommended blocking actions
  Suitable for sharing with CERT-In or banking security teams.
```

---

## STAGE 14 — Demo Preparation

### 📌 Antigravity Prompt 14.1 — Demo Seed Script

```
Create a demo seeding script that populates the platform with 
realistic data for presentation purposes WITHOUT using fake 
or fabricated APK hashes.

Create scripts/seed_demo.py:

This script should:

1. Download real APK samples from MalwareBazaar API:
   endpoint: https://mb-api.abuse.ch/api/v1/
   query: {"query": "get_taginfo", "tag": "apk", "limit": 10}
   Then for each result hash: download the actual APK sample
   (MalwareBazaar provides real malware samples for research)
   
   MalwareBazaar download endpoint:
   POST https://mb-api.abuse.ch/api/v1/
   body: {"query": "get_file", "sha256_hash": "HASH"}
   Note in code: samples are password-protected zip (password: infected)
   Unzip and process.

2. Upload each downloaded APK to our platform via the API:
   POST http://localhost:8001/api/apk/upload
   Wait for analysis to complete (poll status).
   
3. After all APKs analyzed, trigger clustering:
   POST http://localhost:8001/api/campaigns/recluster
   Wait for completion.

4. Print demo readout:
   - "X APKs analyzed"
   - "Y campaigns detected"  
   - "Top campaign: [label] with Z APKs"
   - "Highest risk APK: [name] score [n]"
   - "Shared infrastructure found: [n] pivot points"

5. Create a script demo_walkthrough.py that:
   - Takes the most interesting APK sha256 from step 4
   - Prints the graph expansion step by step
   - Shows the campaign cluster with explanation
   This is your demo script to run live while presenting.

Include requirements: requests, zipfile, time
Add clear comments: "This downloads REAL malware samples 
for research purposes. Only run in isolated environment."
```

### 🔧 Final Manual Checklist Before Demo

```
ENVIRONMENT:
□ Run on isolated machine or VM (you have real malware on it)
□ Disable Windows Defender / AV OR add project folder to exclusions
  (AV will delete your APK samples immediately)
□ All Docker services healthy: docker compose ps
□ MobSF accessible at :8000 with valid API key

DATA:
□ Run seed_demo.py at least 2 hours before demo (analysis takes time)
□ Verify at least 2 campaigns detected with 2+ APKs each
□ Verify the infrastructure graph shows interconnected nodes
□ Pre-generate LLM explanations for top 3 APKs (cache them)
□ Have IOC CSV downloaded and ready to show

DEMO FLOW:
□ Browser tabs pre-opened:
  Tab 1: Dashboard (localhost:3000)
  Tab 2: Fraud Graph with campaign loaded
  Tab 3: A specific HIGH RISK APK report
  Tab 4: Campaign page
□ Have a "new" APK ready to upload live (one you haven't analyzed)
  → The moment you click Analyze and watch it score HIGH is your
    most impressive live moment

BACKUP:
□ Take screenshot of full graph before demo (network can be flaky)
□ Record a 2-min screen recording of the full flow as backup
□ Export one IOC CSV as a static file in case API is slow live

STORY TO TELL:
"In 2024 Indian banking fraud cost ₹2,400 crore. 
 Every one of these APKs was distributed over WhatsApp.
 Our platform detected this [point to campaign] ring 
 in the time it took to upload 3 files.
 Law enforcement could have blocked these 47 domains 
 before a single victim clicked the link."
```

---

## 🧠 Architect's Final Notes

> **Biggest trap teams fall into**: building the UI first and discovering the Neo4j schema doesn't support the queries needed for the graph visualization. You built backend-first. You won't have this problem.

> **Second biggest trap**: over-engineering the ML. HDBSCAN on TLSH is already a legitimate, publishable approach. Don't replace it with a neural net at 2am before the demo.

> **What will impress judges most**: The infrastructure pivot moment — two APKs that look completely unrelated sharing a single IP node — visualized live in the graph. That single Neo4j query doing in milliseconds what takes analysts days. Make sure that works perfectly.

> **If you run out of time**: drop Certstream (Stage 11) and the STIX2 export. Core Neo4j graph + TLSH clustering + LLM explainer + risk score is a complete, impressive system on its own.