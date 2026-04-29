# APK Fraud Intelligence Platform — Complete Demo Tutorial

> This guide walks through everything: how the system works, how to get real APKs, how to set up the Telegram bot, and how to run a live demonstration.

---

## 📐 System Architecture — What Happens to Every APK

```mermaid
flowchart TD
    A([📱 APK Source]) --> B{Input Method}

    B -->|Web UI Upload| C[POST /api/apk/upload]
    B -->|Telegram Bot| D[Bot downloads APK\nfrom Telegram CDN]
    B -->|URL Submission| E[Backend fetches URL]
    B -->|curl / script| C

    D --> C
    E --> C

    C --> F{SHA256\nAlready in DB?}
    F -->|Yes| G[♻️ Return existing\nanalysis instantly]
    F -->|No| H[Store APK → MinIO\nCreate DB record\nStatus = pending]

    H --> I[Celery Task Queue\nRedis broker]

    I --> J[🔬 ANALYSIS PIPELINE\nanalyze_apk_task]

    subgraph pipeline ["Analysis Pipeline (Celery Worker)"]
        J --> J1[10% ⬇️ Download APK\nfrom MinIO]
        J1 --> J2[20% 📊 MobSF\nPermissions, APIs,\nhardcoded secrets]
        J2 --> J3[40% 🔍 Androguard\nCerts, package name,\ncode structure]
        J3 --> J4[55% 🕵️ APKLeaks\nExtract URLs, IPs,\ndomains, API keys]
        J4 --> J5[65% 🛡️ APKiD\nDetect packers,\nobfuscators, anti-VM]
        J5 --> J6[75% ⚔️ YARA Scan\nMatch fraud kit\nsignatures]
        J6 --> J7[85% 🎨 Icon pHash\nBrand impersonation\ndetection]
        J7 --> J8[90% 🌐 Enrich Domains\nURLScan + AbuseIPDB\n+ PhishTank]
        J8 --> J9[95% 🕸️ Neo4j Graph\nWrite APK→Cert→Domain\nnodes and edges]
        J9 --> J10[98% 📈 Risk Score\nWeighted engine\n0-100 score]
        J10 --> J11[100% ✅ Complete\nUpdate DB record]
    end

    J11 --> K{Risk Level?}
    K -->|HIGH / CRITICAL| L[🚨 Create Alert\nin alerts table]
    K -->|All levels| M[📋 Report Available\n/api/apk/{sha}/report]

    L --> N[📤 Telegram Bot\nSends report back\nto original chat]
    M --> N
    M --> O[🌐 Dashboard\nlocalhost:3000]
    M --> P[📁 IOC Export\nCSV / JSON / STIX2 / HTML]

    J11 --> Q[🔄 Campaign Clustering\nTLSH fuzzy hash\nHDBSCAN grouping]
    Q --> R[Neo4j: APK→Campaign\nedge created]
    R --> S{New campaign\nor growing?}
    S -->|Yes| T[🚨 Campaign Alert\nfired]
```

---

## 🤖 Part 1 — Telegram Bot Setup

### Step 1: Create the Bot

1. Open Telegram → search **`@BotFather`** → tap **Start**
2. Send: `/newbot`
3. Choose a **name**: `APK Fraud Sentinel` *(display name)*
4. Choose a **username**: `apkfraud_yourname_bot` *(must end in `bot`)*
5. BotFather replies with your token:
   ```
   Done! Your bot token:
   123456789:ABCdefGHIjklMNOpqrSTUvwxYZ
   ```

### Step 2: Add Token to .env

```bash
# Edit .env in your project root:
nano /home/kevinvcx/Documents/apk-fraud-intelligence-platform/.env

# Find this line and paste your token:
TELEGRAM_BOT_TOKEN=123456789:ABCdefGHIjklMNOpqrSTUvwxYZ
```

### Step 3: Find Your Chat ID (for access control)

**Option A — Personal chat ID:**
1. Message **`@userinfobot`** on Telegram
2. It replies: `Your user ID: 123456789`

**Option B — Group/channel chat ID:**
1. Add **`@username_to_id_bot`** to your group temporarily
2. It tells you the group's ID (negative number like `-100987654321`)

```bash
# Add to .env (leave blank for open honeypot mode):
TELEGRAM_ALLOWED_CHAT_IDS=123456789,-100987654321
```

### Step 4: Start the Bot

```bash
cd /home/kevinvcx/Documents/apk-fraud-intelligence-platform

# Start just the bot (backend must already be running):
docker compose up -d --force-recreate telegram_bot

# Watch bot logs:
docker compose logs telegram_bot -f
```

**Expected output:**
```
[bot] Starting APK Fraud Intelligence Telegram Bot…
[bot] Platform URL: http://backend:8001
[bot] Connected as @apkfraud_yourname_bot (id=123456789)
```

### Step 5: Test the Bot

1. Open Telegram → find your bot → press **Start**
2. Bot replies with a welcome message
3. Send any `.apk` file to the bot
4. Bot replies:
   ```
   📥 Downloading sample.apk… checking for fraud.
   ⏳ APK Received & Queued
   SHA256: 87def7f44573…
   Analysis running… I'll reply when complete (up to 5 min).
   ```
5. After analysis (30 sec – 5 min):
   ```
   🟠 APK ANALYSIS COMPLETE 🟠

   📱 App: Fake SBI Mobile Banking
   📦 Package: com.sbi.kyc.fake
   🔑 SHA256: 87def7f44573…

   ━━━━━━━━━━━━━━━━━━━━━━
   ⚠️ RISK LEVEL: HIGH
   📊 Score: 83/100
   ━━━━━━━━━━━━━━━━━━━━━━

   🚨 Risk Factors:
     • YARA rule matched: Fake_KYC_App (+25pts)
     • 6 dangerous permissions declared (+30pts)
     • Icon 91% similar to SBI Mobile (+20pts)
     • APKiD detected packer: Bangcle (+20pts)
   ```

### Bot Commands

| Command | What it does |
|---|---|
| `/start` | Welcome message + instructions |
| `/status <sha256>` | Check analysis progress for a specific APK |
| *(send .apk file)* | Auto-analyzes and replies with report |
| *(paste .apk URL)* | Bot downloads and analyzes from URL |

---

## 📦 Part 2 — Getting Real APKs to Feed the System

### Source 1: MalwareBazaar (Best for Demo — Free, No Account Needed)

```bash
# Install bazaar CLI (or use web UI):
pip install bazaar

# Search for Android banking trojans:
# Go to: https://bazaar.abuse.ch/browse/tag/apk/

# Download by tag:
curl "https://bazaar.abuse.ch/export/txt/tag/apk/" -o apk_hashes.txt

# Download a specific sample by SHA256:
curl -X POST "https://mb-api.abuse.ch/api/v1/" \
  -d "query=get_file&sha256=<SHA256_HERE>" \
  --output sample.zip
# Password for zip: infected
unzip -P infected sample.zip
```

**Good search tags on MalwareBazaar:**
- `apk` + `banker` → banking trojans
- `apk` + `spyware` → SMS stealers
- `apk` + `dropper` → APK droppers
- Search: `sbi` or `hdfc` or `paytm` → India-targeted samples

### Source 2: AndroZoo (Academic — Millions of Samples)

```bash
# Request access: https://androzoo.uni.lu/access
# (Free for researchers — approved in ~24 hours)

# Once you have an API key, download by SHA256:
curl -O "https://androzoo.uni.lu/api/download?apikey=YOUR_KEY&sha256=<SHA256>"

# Or use the Python client:
pip install androzoo-client
androzoo download -k YOUR_KEY -s <SHA256>
```

### Source 3: Koodous (Community Flagged)

1. Go to [https://koodous.com](https://koodous.com)
2. Search: `sbi kyc` or `hdfc fake` or `paytm clone`
3. Click any result → **Download APK** button
4. Filter by: Detected = Yes, Tag = banker

### Source 4: VirusTotal (If You Have Intelligence Access)

```bash
# Requires VirusTotal Intelligence subscription ($)
# But free tier allows downloading files you uploaded:
vt download <sha256> --apikey $VIRUSTOTAL_API_KEY
```

### Bulk Feed Script — Automate Ingestion

```bash
#!/bin/bash
# feed_apks.sh — Feed a directory of APKs into the platform

APK_DIR="${1:-./apks}"
PLATFORM="http://localhost:8001"

for apk in "$APK_DIR"/*.apk; do
    echo "→ Uploading: $apk"
    response=$(curl -s -X POST "$PLATFORM/api/apk/upload" \
        -F "file=@$apk")
    
    sha=$(echo "$response" | python3 -c "import sys,json; d=json.load(sys.stdin)['data']; print(d['sha256'])")
    status=$(echo "$response" | python3 -c "import sys,json; d=json.load(sys.stdin)['data']; print(d['status'])")
    
    echo "  SHA256: ${sha:0:16}... Status: $status"
    sleep 1  # Don't hammer the API
done

echo "Done. Check http://localhost:3000 for results."
```

```bash
# Make it executable and run:
chmod +x feed_apks.sh
./feed_apks.sh ./my_apk_samples/
```

---

## 🎬 Part 3 — Live Demo Script (Step by Step)

### Pre-Demo Setup (Do This Before Showing Anyone)

```bash
# 1. Download 3-4 sample APKs from MalwareBazaar
mkdir -p ~/demo_apks

# 2. Verify all services are green:
curl -s http://localhost:8001/health | python3 -m json.tool

# 3. Clear the database for a clean demo:
# (ONLY if you want to start fresh)
docker exec apkfraud_postgres psql -U analyst -d apkfraud \
  -c "TRUNCATE apk_samples, alerts, campaigns, extracted_urls, 
               risk_factors, certificates, apk_certificates CASCADE;"

# 4. Make sure Neo4j is empty too:
docker exec apkfraud_neo4j cypher-shell -u neo4j -p fraudplatform123 \
  "MATCH (n) DETACH DELETE n"

# 5. Open the dashboard:
xdg-open http://localhost:3000
```

---

### Demo Minute 0:00 — The Setup Story

> *"An analyst receives a tip that a fake SBI banking app is being distributed via Telegram. Let's watch the platform detect it in real-time."*

---

### Demo Minute 0:30 — Wave 1: First APK (Manual Upload)

```bash
# Upload the first APK (SBI impersonator):
SHA1=$(curl -s -X POST http://localhost:8001/api/apk/upload \
  -F "file=@~/demo_apks/fake_sbi_v1.apk" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['sha256'])")

echo "SHA256: $SHA1"

# Watch the analysis stages in real-time:
watch -n2 "curl -s http://localhost:8001/api/apk/$SHA1/status \
  | python3 -c \"import sys,json; d=json.load(sys.stdin)['data']; \
  print(f'Progress: {d[\\\"progress_pct\\\"]}% | Stage: {d[\\\"current_stage\\\"]} | Status: {d[\\\"status\\\"]}')\" 2>/dev/null"
```

**What the audience sees at each stage:**
```
Progress: 10% | Stage: download        | Status: analyzing
Progress: 20% | Stage: mobsf           | Status: analyzing   ← MobSF scanning
Progress: 40% | Stage: androguard      | Status: analyzing   ← Certificate extracted
Progress: 55% | Stage: apkleaks        | Status: analyzing   ← URLs found
Progress: 65% | Stage: apkid           | Status: analyzing   ← Packer detected!
Progress: 75% | Stage: yara            | Status: analyzing   ← YARA rule matched!
Progress: 85% | Stage: brand_check     | Status: analyzing   ← Icon similarity check
Progress: 95% | Stage: neo4j           | Status: analyzing   ← Graph being built
Progress: 100% | Stage: done           | Status: complete
```

```bash
# Get the full report:
curl -s http://localhost:8001/api/apk/$SHA1/report | python3 -m json.tool
```

> *"Risk score: 87/100. HIGH risk. The platform found it impersonates SBI, reads SMS, and connects to a C2 server."*

---

### Demo Minute 2:00 — Wave 2: Bot Receives Second APK

> *"Now a second variant appears on Telegram. The bot picks it up automatically."*

**Send the second APK file to your Telegram bot directly.**

The bot will reply automatically:
```
📥 Downloading fake_sbi_v2.apk… checking for fraud.
⏳ APK Received & Queued — SHA256: a4f8c2d1...
```

*(wait for analysis)*

```
🟠 APK ANALYSIS COMPLETE 🟠
📱 App: SBI YONO Clone
Risk Level: HIGH | Score: 79/100
🔗 Campaign: Campaign_001 — APK #2 joined existing cluster!
```

> *"The second APK has been automatically clustered with the first — same signing certificate. Campaign_001 is born."*

```bash
# Show the certificate link in Neo4j:
docker exec apkfraud_neo4j cypher-shell -u neo4j -p fraudplatform123 \
  "MATCH (a:APK)-[:SIGNED_BY]->(c:Certificate)<-[:SIGNED_BY]-(b:APK) 
   WHERE a <> b 
   RETURN a.sha256, c.sha1, b.sha256"
```

---

### Demo Minute 4:00 — Wave 3: Graph Visualization

> *"Now let's look at the fraud ring forming in the graph."*

```bash
# Export the full campaign subgraph:
curl -s "http://localhost:8001/api/graph/campaign/Campaign_001" \
  | python3 -m json.tool | head -60
```

Open Neo4j Browser at **http://localhost:7474** and run:
```cypher
// Show the fraud ring — all connected to Campaign_001
MATCH path = (c:Campaign {label: "Campaign_001"})<-[:MEMBER_OF]-(a:APK)
             -[:SIGNED_BY]->(cert:Certificate)
OPTIONAL MATCH (a)-[:CALLS]->(d:Domain)
RETURN path, d
```

> *"Two APKs, one shared certificate, one C2 domain. This is the entire fraud infrastructure — found in under 4 minutes."*

---

### Demo Minute 5:30 — The Killer Moment: IOC Export

> *"One click — here's everything a bank's security team needs to block this campaign."*

```bash
# Get campaign ID:
CAMP_ID=$(curl -s http://localhost:8001/api/campaigns \
  | python3 -c "import sys,json; cs=json.load(sys.stdin)['data']['items']; print(cs[0]['id'])")

# Export blocklist (for firewall/DNS):
curl -o blocklist.txt "http://localhost:8001/api/campaigns/$CAMP_ID/export?fmt=txt"
cat blocklist.txt

# Export STIX 2.1 bundle (for CERT-In / SOC sharing):
curl -o threat_intel.stix2 "http://localhost:8001/api/campaigns/$CAMP_ID/export?fmt=stix2"

# Export HTML report (for management / law enforcement):
curl -o report.html "http://localhost:8001/api/campaigns/$CAMP_ID/export?fmt=html"
xdg-open report.html
```

---

## 🔬 Part 4 — Understanding What Each Stage Actually Does

### Stage 1: MobSF (20%)

MobSF is a full static analysis engine that decompiles the APK and checks:
- **Dangerous permissions** — `READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, etc.
- **Hardcoded secrets** — API keys, base64-encoded strings, Firebase URLs
- **Android Manifest issues** — exported activities, debug flags, backup allowed
- **Network security** — cleartext traffic allowed, certificate pinning disabled
- **Embedded trackers** — which ad/analytics SDKs are included

**What you see in the report:**
```json
"permissions": ["READ_SMS", "SEND_SMS", "READ_CONTACTS", ...],
"high_severity_issues": [
  {"title": "Cleartext Traffic", "description": "App allows HTTP traffic"},
  {"title": "Exported Activity", "description": "Login screen exported"}
]
```

### Stage 2: Androguard (40%)

Parses the APK's DEX bytecode and certificate:
- **Certificate fingerprint** — SHA1 of the signing cert (the "DNA" of the developer)
- **Package name** — `com.sbi.fraudulent.kyc`
- **Code structure** — all class/method names (used for ML clustering later)
- **Suspicious patterns** — reflection, DexClassLoader, accessibility service hooks, overlay attacks

**Why certificates matter:** Two totally different APKs signed with the same cert = same developer. This is how campaign attribution works.

### Stage 3: APKLeaks (55%)

Scans DEX bytecode and string constants for leaked intelligence:
- **C2 URLs** — `https://45.33.x.x/collect` hardcoded in the code
- **Firebase/AWS keys** — credentials left in the app
- **IP addresses** — direct IP connections (avoiding DNS)
- **Email addresses** — developer contact info often left in debug builds

### Stage 4: APKiD (65%)

Fingerprints the build toolchain:
- **Compiler** — `dx`, `d8`, `dexlib` (each leaves a signature)
- **Packers** — Bangcle, APKProtect, Jiagu (legitimate apps don't need these)
- **Obfuscators** — ProGuard (normal), DexGuard (expensive, used by malware)
- **Anti-analysis tricks** — anti-debug, anti-VM, anti-disassembly

**Why it matters:** A banking app using a packer is almost certainly malicious. Legitimate banks don't hide their code from analysis tools.

### Stage 5: YARA (75%)

Scans the raw APK bytes against known malware signatures:
- Rules in `data/yara_rules/fraud_kits.yar`
- Match against patterns like: SMS forwarding code, overlay window setup, SBI package references
- Returns rule name + severity (CRITICAL/HIGH/MEDIUM)

### Stage 6: Icon pHash (85%)

Compares the app icon against your Golden Master database:
- Extracts `ic_launcher.png` from the APK zip
- Computes a perceptual hash (pHash) — resistant to resizing/recoloring
- Hamming distance to known legit app icons
- `similarity > 0.85` → brand impersonation flagged

### Stage 7: Domain Enrichment (90%)

For every URL/IP found by APKLeaks:
- **URLScan.io** — submits the domain for scanning, checks redirect chains
- **AbuseIPDB** — scores the resolved IP (0-100 abuse confidence)
- **PhishTank** — checks against known phishing URL database

### Stage 8: Neo4j Graph (95%)

Creates the knowledge graph:
```
(APK:sha256) -[:SIGNED_BY]→ (Certificate:sha1)
(APK:sha256) -[:CALLS]→     (Domain:fqdn)
(Domain:fqdn) -[:RESOLVES_TO]→ (IP:address)
(APK:sha256) -[:MEMBER_OF]→ (Campaign:label)
```

This is what enables the "pivot" investigations — given one APK, find all related infrastructure.

### Stage 9: Risk Scoring (98%)

Weighted engine producing a 0-100 score:

| Factor | Max Points |
|---|---|
| YARA rule match | +25 per rule hit |
| Dangerous permissions (≥6) | +30 |
| Brand impersonation (>85% similar) | +30 |
| Packer detected | +20 |
| Anti-analysis tricks | +15 |
| Dynamic code loading | +15 |
| Overlay attack pattern | +20 |
| Self-signed certificate | +10 |
| MobSF score < 60/100 | up to +24 |

**Score → Level:**
- 90+ → CRITICAL 🔴
- 70-89 → HIGH 🟠  
- 40-69 → MEDIUM 🟡
- 0-39 → LOW 🟢

---

## 📋 Quick Reference Commands

```bash
# Health check all services:
curl -s http://localhost:8001/health | python3 -m json.tool

# Upload an APK and get SHA256:
SHA=$(curl -s -X POST http://localhost:8001/api/apk/upload \
  -F "file=@myapp.apk" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['sha256'])")

# Check analysis progress:
curl -s http://localhost:8001/api/apk/$SHA/status | python3 -m json.tool

# Get full report:
curl -s http://localhost:8001/api/apk/$SHA/report | python3 -m json.tool

# Get LLM explanation (needs GEMINI_API_KEY):
curl -s "http://localhost:8001/api/apk/$SHA/explain?audience=investigator" | python3 -m json.tool

# Export IOC blocklist:
curl -o blocklist.txt "http://localhost:8001/api/apk/$SHA/export?fmt=txt"

# List all APKs:
curl -s "http://localhost:8001/api/apk/list?page=1&page_size=20" | python3 -m json.tool

# List campaigns:
curl -s http://localhost:8001/api/campaigns | python3 -m json.tool

# List alerts:
curl -s http://localhost:8001/api/alerts | python3 -m json.tool

# Start Telegram bot (after setting token in .env):
docker compose up -d --force-recreate telegram_bot
docker compose logs telegram_bot -f

# Feed a folder of APKs:
for f in ~/demo_apks/*.apk; do
  echo "Uploading $f..."
  curl -s -X POST http://localhost:8001/api/apk/upload -F "file=@$f" | \
    python3 -c "import sys,json; d=json.load(sys.stdin)['data']; print(d['sha256'][:16], d['status'])"
  sleep 2
done

# Neo4j - find all APKs sharing a certificate:
docker exec apkfraud_neo4j cypher-shell -u neo4j -p fraudplatform123 \
  "MATCH (a:APK)-[:SIGNED_BY]->(c:Certificate)<-[:SIGNED_BY]-(b:APK) WHERE a<>b RETURN a.sha256, c.sha1, b.sha256 LIMIT 10"

# Neo4j - find shared C2 infrastructure:
docker exec apkfraud_neo4j cypher-shell -u neo4j -p fraudplatform123 \
  "MATCH (a:APK)-[:CALLS]->(d:Domain)<-[:CALLS]-(b:APK) WHERE a<>b RETURN a.sha256, d.fqdn, b.sha256"
```

---

## 🌐 Web UIs Reference

| Service | URL | Credentials |
|---|---|---|
| **Platform Dashboard** | http://localhost:3000 | — |
| **Platform API Docs** | http://localhost:8001/api/docs | — |
| **MobSF** | http://localhost:8000 | admin / mobsf |
| **Neo4j Browser** | http://localhost:7474 | neo4j / fraudplatform123 |
| **MinIO Console** | http://localhost:9001 | minioadmin / (your .env password) |
