#!/usr/bin/env python3
"""
fetch_and_ingest.py  v2
========================
Downloads real Android malware APKs from MalwareBazaar's PUBLIC CSV export
(no API key or auth required) and ingests them into the APK Fraud Platform.

Strategy:
  1. Parse the public recent-samples CSV  (https://bazaar.abuse.ch/export/csv/recent/)
  2. Filter rows where file_type = "apk"
  3. Download each sample via the download link (zipfile, password = "infected")
  4. POST to platform /api/apk/upload
  5. Wait for analysis to finish
  6. Print final graph stats
"""
import csv
import io
import re
import time
import zipfile

import requests

PLATFORM      = "http://localhost:8001"
MB_CSV_URL    = "https://bazaar.abuse.ch/export/csv/recent/"
MB_DOWNLOAD   = "https://mb-api.abuse.ch/api/v1/"
ZIP_PASS      = b"infected"
MAX_SAMPLES   = 15
UPLOAD_SLEEP  = 2
ANALYSIS_WAIT = 150   # seconds per APK before timeout

session = requests.Session()
session.headers.update({"User-Agent": "APK-Fraud-Research/2.0 (educational)"})


# ── Helpers ───────────────────────────────────────────────────────────────────

def fetch_apk_sha256s_from_csv() -> list[tuple[str, str]]:
    """Parse the public MalwareBazaar CSV and return [(sha256, filename)] for APKs."""
    print("[1] Fetching recent sample list from MalwareBazaar CSV …")
    resp = session.get(MB_CSV_URL, timeout=60)
    resp.raise_for_status()
    text = resp.text

    results: list[tuple[str, str]] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        # Skip comment lines
        if not row or row[0].startswith("#"):
            continue
        # CSV columns (0-indexed):
        # 0=first_seen, 1=sha256, 2=md5, 3=sha1, 4=reporter,
        # 5=file_name, 6=file_type, 7=mime_type, 8=signature, …
        if len(row) < 8:
            continue
        sha256    = row[1].strip().strip('"')
        fname     = row[5].strip().strip('"')
        file_type = row[6].strip().strip('"').lower()
        mime_type = row[7].strip().strip('"').lower()

        if (file_type == "apk"
                or fname.lower().endswith(".apk")
                or "android" in mime_type):
            # Normalise filename
            if not fname.lower().endswith(".apk"):
                fname = fname.split(".")[0][:20] + ".apk"
            results.append((sha256, fname))

        if len(results) >= MAX_SAMPLES:
            break

    print(f"  Found {len(results)} APK entries in CSV")
    return results


def download_from_mb(sha256: str) -> bytes | None:
    """Download a sample from MalwareBazaar (returns raw APK bytes)."""
    try:
        resp = session.post(
            MB_DOWNLOAD,
            data={"query": "get_file", "sha256_hash": sha256},
            timeout=90,
            stream=True,
        )
        if resp.status_code != 200:
            return None

        raw = resp.content

        # MalwareBazaar wraps in password-protected zip
        if raw[:2] == b"PK":
            try:
                zf    = zipfile.ZipFile(io.BytesIO(raw))
                names = zf.namelist()
                # Prefer the APK file inside the zip
                apk_name = next(
                    (n for n in names if n.lower().endswith(".apk")),
                    names[0] if names else None,
                )
                if apk_name:
                    return zf.read(apk_name, pwd=ZIP_PASS)
            except Exception as ze:
                print(f"    [!] Zip error: {ze}")
                return None

        # Sometimes the raw bytes are the APK directly
        if raw[:4] == b"PK\x03\x04":   # zip magic (APK is a zip)
            return raw

        return None
    except Exception as exc:
        print(f"    [!] Download error: {exc}")
        return None


def upload_apk(apk_bytes: bytes, fname: str) -> dict:
    files = {"file": (fname, io.BytesIO(apk_bytes),
                       "application/vnd.android.package-archive")}
    resp = session.post(f"{PLATFORM}/api/apk/upload", files=files, timeout=30)
    resp.raise_for_status()
    return resp.json()


def wait_complete(sha256: str, timeout: int = ANALYSIS_WAIT) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r  = session.get(f"{PLATFORM}/api/apk/{sha256}/status", timeout=10)
            d  = r.json().get("data", {})
            st = d.get("status", "")
            pct = d.get("progress_pct", 0)
            if st in ("complete", "failed"):
                print()
                return st
            print(f"    ↳ {pct:3d}%  [{st}]          ", end="\r", flush=True)
        except Exception:
            pass
        time.sleep(5)
    print()
    return "timeout"


def graph_stats() -> dict:
    try:
        r = session.get(f"{PLATFORM}/api/graph/overview", timeout=15)
        d = r.json().get("data", {})
        return {
            "nodes": len(d.get("nodes", [])),
            "edges": len(d.get("edges", [])),
            **d.get("stats", {}),
        }
    except Exception:
        return {}


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  APK Fraud Platform — Bulk MalwareBazaar Ingest  v2")
    print("=" * 60)

    # Initial graph state
    before = graph_stats()
    print(f"\n  Graph before: {before.get('nodes', 0)} nodes | {before.get('edges', 0)} edges\n")

    # Collect samples
    samples = fetch_apk_sha256s_from_csv()
    if not samples:
        print("  [!] No APK samples found in CSV — aborting.")
        return

    results = {"new": 0, "duplicate": 0, "failed": 0, "download_fail": 0}

    print(f"\n[2] Processing {len(samples)} samples …\n")
    for i, (sha256, fname) in enumerate(samples, 1):
        print(f"[{i:02d}/{len(samples)}] {sha256[:24]}…  ({fname})")

        # Download
        apk_bytes = download_from_mb(sha256)
        if not apk_bytes or len(apk_bytes) < 2000:
            print(f"  ✗ Download failed or file too small")
            results["download_fail"] += 1
            time.sleep(1)
            continue

        size_kb = len(apk_bytes) // 1024
        print(f"  ↓ {size_kb} KB downloaded")

        # Upload
        try:
            resp_data = upload_apk(apk_bytes, fname)
        except Exception as exc:
            print(f"  ✗ Upload error: {exc}")
            results["failed"] += 1
            continue

        data   = resp_data.get("data", {})
        status = data.get("status", "unknown")
        job_sha = data.get("sha256", sha256)

        if status == "duplicate":
            print(f"  ♻  Already in DB")
            results["duplicate"] += 1
        else:
            final = wait_complete(job_sha)
            sym = "✓" if final == "complete" else "✗"
            print(f"  {sym}  Analysis: {final}")
            if final == "complete":
                results["new"] += 1
            else:
                results["failed"] += 1

        time.sleep(UPLOAD_SLEEP)

    # Final graph state
    after = graph_stats()

    print(f"\n{'=' * 60}")
    print(f"  INGEST COMPLETE")
    print(f"  New analyses  : {results['new']}")
    print(f"  Duplicates    : {results['duplicate']}")
    print(f"  Download fails: {results['download_fail']}")
    print(f"  Other fails   : {results['failed']}")
    print(f"\n  Graph BEFORE  → {before.get('nodes', 0)} nodes | {before.get('edges', 0)} edges")
    print(f"  Graph AFTER   → {after.get('nodes', 0)} nodes | {after.get('edges', 0)} edges")
    print(f"\n  Node breakdown:")
    for k in ("apks", "certificates", "domains", "ips", "campaigns", "brands"):
        b = before.get(k, 0)
        a = after.get(k, 0)
        diff = a - b
        bar = "+" * min(diff, 30) if diff > 0 else ""
        print(f"    {k:15s}: {b:3d} → {a:3d}  {bar}")
    print(f"\n  → Open http://localhost:3000/graph to see the fraud graph")
    print(f"{'=' * 60}\n")


if __name__ == "__main__":
    main()
