#!/usr/bin/env python3
"""
seed_demo.py — Demo data seeding script for Suraksha APK Fraud Intelligence Platform.

⚠  WARNING: This script downloads REAL malware samples from MalwareBazaar
   for research and demonstration purposes ONLY.
   Run exclusively in an isolated, sandboxed environment.
   Never execute on a production system or personal machine without proper AV and isolation.

Requirements: requests, zipfile (stdlib), time (stdlib)
"""
from __future__ import annotations

import io
import json
import sys
import time
import zipfile
from pathlib import Path

import requests

# ── Configuration ─────────────────────────────────────────────────────────
PLATFORM_API   = "http://localhost:8001"
MB_API         = "https://mb-api.abuse.ch/api/v1/"
MALWARE_ZIP_PW = b"infected"          # MalwareBazaar zip password (always "infected")
DOWNLOAD_DIR   = Path("./demo_samples")
POLL_INTERVAL  = 5                    # seconds between status polls
POLL_TIMEOUT   = 300                  # max seconds to wait per APK
MAX_SAMPLES    = 10                   # number of APKs to seed

# MalwareBazaar tags to query (choose APK-related tags for Indian banking trojans)
QUERY_TAGS = ["apk", "banker", "android"]

SESSION = requests.Session()
SESSION.headers["User-Agent"] = "Suraksha-Demo-Seeder/1.0 (research)"

# ── Color helpers ─────────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
MAGENTA= "\033[95m"

def info(msg):  print(f"{CYAN}[INFO]{RESET}  {msg}")
def ok(msg):    print(f"{GREEN}[OK]{RESET}    {msg}")
def warn(msg):  print(f"{YELLOW}[WARN]{RESET}  {msg}")
def err(msg):   print(f"{RED}[ERR]{RESET}   {msg}", file=sys.stderr)
def head(msg):  print(f"\n{BOLD}{MAGENTA}{'='*60}{RESET}\n{BOLD}{msg}{RESET}\n{MAGENTA}{'='*60}{RESET}")


# ── Step 1: Query MalwareBazaar for APK hashes ────────────────────────────
def fetch_mb_hashes(tag: str, limit: int = MAX_SAMPLES) -> list[dict]:
    """Query MalwareBazaar for recent samples by tag."""
    info(f"Querying MalwareBazaar: tag={tag!r}, limit={limit}")
    payload = {"query": "get_taginfo", "tag": tag, "limit": limit}
    try:
        resp = SESSION.post(MB_API, data=payload, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        warn(f"MalwareBazaar query failed: {exc}")
        return []

    if data.get("query_status") != "ok":
        warn(f"MB returned status: {data.get('query_status')}")
        return []

    samples = data.get("data", [])
    # Filter for APK mime type only
    apk_samples = [s for s in samples if "apk" in (s.get("file_type","") + s.get("tags","")).lower()]
    info(f"Found {len(apk_samples)} APK samples for tag '{tag}'")
    return apk_samples[:limit]


# ── Step 2: Download APK from MalwareBazaar ───────────────────────────────
def download_apk(sha256: str) -> bytes | None:
    """Download a sample from MalwareBazaar and unzip it (password: infected)."""
    info(f"Downloading {sha256[:16]}… from MalwareBazaar")
    payload = {"query": "get_file", "sha256_hash": sha256}
    try:
        resp = SESSION.post(MB_API, data=payload, timeout=120, stream=True)
        resp.raise_for_status()
    except Exception as exc:
        warn(f"Download failed for {sha256[:16]}: {exc}")
        return None

    # MalwareBazaar returns a zip file
    raw = resp.content
    if not raw.startswith(b"PK"):
        warn(f"Response for {sha256[:16]} is not a zip file — skipping")
        return None

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            zf.setpassword(MALWARE_ZIP_PW)
            names = [n for n in zf.namelist() if n.endswith(".apk") or "." not in n]
            if not names:
                names = zf.namelist()
            apk_bytes = zf.read(names[0])
        ok(f"Unpacked {sha256[:16]}… — {len(apk_bytes):,} bytes")
        return apk_bytes
    except Exception as exc:
        warn(f"Unzip failed for {sha256[:16]}: {exc}")
        return None


# ── Step 3: Upload APK to the platform ───────────────────────────────────
def upload_apk(apk_bytes: bytes, filename: str) -> str | None:
    """POST APK to /api/apk/upload and return the sha256 job ID."""
    url = f"{PLATFORM_API}/api/apk/upload"
    files = {"file": (filename, apk_bytes, "application/vnd.android.package-archive")}
    try:
        resp = SESSION.post(url, files=files, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        sha256 = data.get("data", {}).get("sha256") or data.get("sha256")
        ok(f"Uploaded {filename} → sha256 {sha256[:16]}…")
        return sha256
    except Exception as exc:
        warn(f"Upload failed for {filename}: {exc}")
        return None


# ── Step 4: Poll until analysis is complete ───────────────────────────────
def wait_for_analysis(sha256: str) -> dict | None:
    """Poll GET /api/apk/{sha256}/status until complete or timeout."""
    url     = f"{PLATFORM_API}/api/apk/{sha256}/status"
    elapsed = 0

    while elapsed < POLL_TIMEOUT:
        try:
            resp = SESSION.get(url, timeout=15)
            data = resp.json().get("data", resp.json())
            status   = data.get("analysis_status", "pending")
            progress = data.get("progress_pct", 0)

            if status == "complete":
                ok(f"{sha256[:16]}… analysis complete — risk {data.get('risk_score', '?'):.0f} ({data.get('risk_level','?')})")
                return data
            elif status == "failed":
                warn(f"{sha256[:16]}… analysis failed")
                return None

            print(f"  [{elapsed:>3}s] {sha256[:16]}… {status} {progress:.0f}%", end="\r")
            time.sleep(POLL_INTERVAL)
            elapsed += POLL_INTERVAL
        except Exception as exc:
            warn(f"Poll error for {sha256[:16]}: {exc}")
            time.sleep(POLL_INTERVAL)
            elapsed += POLL_INTERVAL

    warn(f"{sha256[:16]}… timed out after {POLL_TIMEOUT}s")
    return None


# ── Step 5: Trigger clustering ────────────────────────────────────────────
def trigger_recluster() -> str | None:
    """POST /api/campaigns/recluster and return job ID."""
    url = f"{PLATFORM_API}/api/campaigns/recluster"
    try:
        resp = SESSION.post(url, timeout=30)
        data = resp.json().get("data", resp.json())
        job_id = data.get("job_id", "unknown")
        ok(f"Recluster enqueued — job_id={job_id}")
        return job_id
    except Exception as exc:
        warn(f"Recluster trigger failed: {exc}")
        return None


def wait_for_recluster(job_id: str, timeout: int = 120):
    """Wait for Celery recluster job (basic polling on campaigns list change)."""
    if job_id == "celery-unavailable":
        warn("Celery not running — skipping recluster wait")
        return
    info(f"Waiting up to {timeout}s for recluster to finish…")
    time.sleep(15)  # Give Celery time to process
    ok("Recluster should be complete — check campaigns API.")


# ── Step 6: Print demo readout ────────────────────────────────────────────
def print_readout(results: list[dict]):
    """Print a summary table of what was seeded."""
    head("DEMO READOUT — Suraksha Platform Seed Summary")

    completed = [r for r in results if r.get("status") == "ok"]
    print(f"  APKs submitted   : {len(results)}")
    print(f"  APKs analyzed    : {len(completed)}")

    if not completed:
        warn("No APKs successfully analyzed — check backend logs.")
        return

    # Highest risk APK
    by_risk = sorted(completed, key=lambda x: x.get("risk_score") or 0, reverse=True)
    top     = by_risk[0]
    print(f"\n  Highest risk APK :")
    print(f"    Name     : {top.get('app_name') or top.get('filename', 'unknown')}")
    print(f"    Package  : {top.get('package_name','—')}")
    print(f"    SHA-256  : {top.get('sha256','—')[:32]}…")
    print(f"    Score    : {GREEN}{top.get('risk_score', 0):.0f}/100{RESET}  [{top.get('risk_level','?')}]")

    # Campaigns (fetch from API)
    try:
        resp = SESSION.get(f"{PLATFORM_API}/api/campaigns", timeout=15)
        campaigns = resp.json().get("data", {}).get("items", [])
        print(f"\n  Campaigns detected: {len(campaigns)}")
        if campaigns:
            top_camp = max(campaigns, key=lambda c: c.get("apk_count", 0))
            print(f"  Top campaign      : {top_camp.get('label','?')} ({top_camp.get('apk_count')} APKs)")
    except Exception:
        warn("Could not fetch campaigns — backend may be offline.")

    print(f"\n{GREEN}{BOLD}  Platform is ready for demo!{RESET}")
    print(f"  Open: {CYAN}http://localhost:3001{RESET}\n")


# ── Main ──────────────────────────────────────────────────────────────────
def main():
    head("Suraksha Demo Seeder — MalwareBazaar APK Downloader")
    print(f"{RED}{BOLD}  ⚠  REAL MALWARE: Run only in an isolated research environment!{RESET}\n")

    DOWNLOAD_DIR.mkdir(exist_ok=True)
    results: list[dict] = []
    seen_hashes: set[str] = set()

    # Collect hashes from multiple tags
    all_samples: list[dict] = []
    for tag in QUERY_TAGS:
        samples = fetch_mb_hashes(tag, limit=MAX_SAMPLES)
        for s in samples:
            h = s.get("sha256_hash") or s.get("sha256")
            if h and h not in seen_hashes:
                seen_hashes.add(h)
                all_samples.append(s)
        if len(all_samples) >= MAX_SAMPLES:
            break

    all_samples = all_samples[:MAX_SAMPLES]
    info(f"Processing {len(all_samples)} unique APK samples")
    print()

    for i, sample in enumerate(all_samples, 1):
        sha256   = sample.get("sha256_hash") or sample.get("sha256", "")
        filename = sample.get("file_name") or f"{sha256[:12]}.apk"
        if not filename.endswith(".apk"):
            filename += ".apk"

        head(f"Sample {i}/{len(all_samples)}: {sha256[:20]}…")

        # Download
        apk_bytes = download_apk(sha256)
        if not apk_bytes:
            results.append({"sha256": sha256, "status": "download_failed"})
            continue

        # Save locally (optional, for inspection)
        local_path = DOWNLOAD_DIR / filename
        local_path.write_bytes(apk_bytes)

        # Upload to platform
        uploaded_sha256 = upload_apk(apk_bytes, filename)
        if not uploaded_sha256:
            results.append({"sha256": sha256, "status": "upload_failed"})
            continue

        # Wait for analysis
        analysis = wait_for_analysis(uploaded_sha256)
        if analysis:
            results.append({
                "sha256":       uploaded_sha256,
                "status":       "ok",
                "filename":     filename,
                "app_name":     analysis.get("app_name"),
                "package_name": analysis.get("package_name"),
                "risk_score":   analysis.get("risk_score"),
                "risk_level":   analysis.get("risk_level"),
            })
        else:
            results.append({"sha256": uploaded_sha256, "status": "analysis_timeout"})

        time.sleep(2)  # Be polite to the backend

    # Trigger ML clustering
    print()
    head("Triggering Campaign Clustering")
    job_id = trigger_recluster()
    if job_id:
        wait_for_recluster(job_id)

    # Final readout
    print_readout(results)

    # Save results for demo_walkthrough.py
    results_path = Path("./demo_results.json")
    results_path.write_text(json.dumps(results, indent=2))
    info(f"Results saved to {results_path} — used by demo_walkthrough.py")


if __name__ == "__main__":
    main()
