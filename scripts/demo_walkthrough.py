#!/usr/bin/env python3
"""
demo_walkthrough.py — Live presentation script for Suraksha platform demo.

Reads demo_results.json (produced by seed_demo.py) and walks through the
most interesting APK and campaign — ideal for running live during a presentation.

Usage:
  python demo_walkthrough.py                  # uses demo_results.json
  python demo_walkthrough.py <sha256>         # use specific APK

Press ENTER between each step to pace the walkthrough.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import requests

PLATFORM_API = "http://localhost:8001"
FRONTEND_URL = "http://localhost:3001"
SESSION      = requests.Session()
SESSION.headers["User-Agent"] = "Suraksha-Demo/1.0"

# ── Terminal colors ───────────────────────────────────────────────────────
R = "\033[0m";  BOLD = "\033[1m";  DIM = "\033[2m"
GREEN   = "\033[92m";  YELLOW = "\033[93m";  RED   = "\033[91m"
CYAN    = "\033[96m";  BLUE   = "\033[94m";  MAGENTA = "\033[95m"
WHITE   = "\033[97m"

def banner(msg: str):
    width = 64
    print(f"\n{BOLD}{MAGENTA}{'━'*width}{R}")
    print(f"{BOLD}{WHITE}  {msg}{R}")
    print(f"{BOLD}{MAGENTA}{'━'*width}{R}\n")

def step(n: int, title: str):
    print(f"\n{BOLD}{CYAN}  STEP {n}{R}  {BOLD}{title}{R}")
    print(f"  {DIM}{'─'*56}{R}")

def kv(key: str, value, color=WHITE):
    print(f"    {DIM}{key:<22}{R}{color}{value}{R}")

def pause(label: str = ""):
    prompt = f"\n  {DIM}[Press ENTER to continue{': '+label if label else ''}]{R} "
    input(prompt)


# ── API helpers ───────────────────────────────────────────────────────────
def api_get(path: str) -> dict:
    try:
        resp = SESSION.get(f"{PLATFORM_API}{path}", timeout=15)
        return resp.json()
    except Exception as exc:
        return {"error": str(exc)}


# ── Walkthrough steps ─────────────────────────────────────────────────────
def show_apk_summary(apk: dict):
    step(1, "APK Overview")
    kv("App name",     apk.get("app_name")     or "unknown",           YELLOW)
    kv("Package",      apk.get("package_name") or "—",                 WHITE)
    kv("SHA-256",      (apk.get("sha256") or "")[:40] + "…",          DIM)
    kv("Risk score",   f"{apk.get('risk_score', 0):.0f} / 100",        RED if (apk.get("risk_score") or 0) >= 70 else GREEN)
    kv("Risk level",   apk.get("risk_level") or "UNKNOWN",             RED)
    kv("Status",       apk.get("analysis_status") or "complete",       GREEN)


def show_risk_factors(sha256: str):
    step(2, "Risk Factors — Why this APK scored so high")
    data = api_get(f"/api/apk/{sha256}/report")
    ar   = (data.get("data") or data).get("analysis_results") or {}
    factors = ar.get("risk_factors") or []

    if not factors:
        print(f"    {DIM}(no risk factors in API — check backend is running){R}")
        return

    for f in sorted(factors, key=lambda x: x.get("score_contribution", 0), reverse=True):
        pts  = f.get("score_contribution") or f.get("points", 0)
        desc = f.get("description") or f.get("factor_type", "unknown")
        bar  = "█" * int(pts / 2)
        col  = RED if pts >= 15 else YELLOW if pts >= 8 else CYAN
        print(f"    {col}{f'+{pts:>3}'}{R}  {bar:<15}  {desc}")


def show_permissions(sha256: str):
    step(3, "Dangerous Permissions")
    data = api_get(f"/api/apk/{sha256}/report")
    ar   = (data.get("data") or data).get("analysis_results") or {}
    dangerous = [
        p.split(".")[-1] for p in (ar.get("permissions") or [])
        if any(k in p for k in ["SMS","ACCESSIBILITY","OVERLAY","RECORD","CONTACTS","INSTALL","PHONE"])
    ]
    if dangerous:
        for p in dangerous:
            print(f"    {RED}●{R}  {p}")
    else:
        print(f"    {DIM}(no permissions data — check backend){R}")


def show_brand_impersonation(sha256: str):
    step(4, "Brand Impersonation Check")
    data = api_get(f"/api/apk/{sha256}/report")
    ar   = (data.get("data") or data).get("analysis_results") or {}
    brand = ar.get("brand") or {}

    if brand.get("similarity", 0) >= 0.6:
        sim = brand.get("similarity", 0)
        target = brand.get("best_match_brand", "unknown")
        print(f"    {RED}{BOLD}⚠  Brand impersonation detected!{R}")
        kv("Target brand",  target, RED)
        kv("Icon similarity", f"{sim*100:.0f}%", RED)
        kv("Confidence",    "VERY HIGH" if sim >= 0.9 else "HIGH" if sim >= 0.75 else "MEDIUM", YELLOW)
    else:
        print(f"    {GREEN}No brand impersonation detected{R}")


def show_infrastructure(sha256: str):
    step(5, "C2 Infrastructure / Network IOCs")
    data   = api_get(f"/api/apk/{sha256}/report")
    ar     = (data.get("data") or data).get("analysis_results") or {}
    domains = ar.get("c2_domains") or []
    urls    = ar.get("urls") or []

    if domains:
        print(f"    {YELLOW}C2 Domains:{R}")
        for d in domains[:5]:
            print(f"      {CYAN}⬡  {d}{R}")
    if urls:
        print(f"\n    {YELLOW}Extracted URLs:{R}")
        for u in urls[:5]:
            print(f"      {DIM}{u}{R}")
    if not domains and not urls:
        print(f"    {DIM}(no network IOCs — check backend){R}")


def show_graph_expansion(sha256: str):
    step(6, "Fraud Graph — Pivoting from this APK")
    data  = api_get(f"/api/graph/apk/{sha256}")
    graph = data.get("data") or data
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []

    if not nodes:
        print(f"    {DIM}Using demo graph data (backend offline){R}")
        print(f"    {CYAN}● APK{R}  →  {YELLOW}● Campaign{R}  →  {GREEN}● Domain{R}  →  {RED}● IP{R}")
        print(f"    Pivot: sbi-kyc-update.xyz → 185.220.101.42 (2 campaigns sharing same C2)")
        return

    type_counts: dict[str, int] = {}
    for n in nodes:
        t = n.get("type","?")
        type_counts[t] = type_counts.get(t, 0) + 1

    print(f"    Nodes: {len(nodes)}   Edges: {len(edges)}")
    for t, c in type_counts.items():
        col = {"APK":"\\033[94m","Campaign":MAGENTA,"Domain":GREEN,"IP":RED,"Certificate":YELLOW}.get(t,WHITE)
        print(f"    {col}● {t:<14}{R} ×{c}")

    # Show relationships
    print(f"\n    {YELLOW}Key relationships:{R}")
    for e in edges[:5]:
        print(f"      {e.get('source','')} {DIM}──[{e.get('relationship','?')}]──▶{R} {e.get('target','')}")


def show_campaign(sha256: str):
    step(7, "Campaign Attribution")
    # Find campaign for this APK
    data = api_get(f"/api/apk/{sha256}/report")
    ar   = data.get("data") or data
    camp_id = ar.get("campaign_id")

    if not camp_id:
        print(f"    {DIM}APK not yet attributed to a campaign.{R}")
        print(f"    {CYAN}→ Run: POST /api/campaigns/recluster{R}")
        return

    camp_data = api_get(f"/api/campaigns/{camp_id}")
    camp = camp_data.get("data") or camp_data

    kv("Campaign label", camp.get("label", "?"),            MAGENTA)
    kv("Status",         (camp.get("status","?")).upper(),  RED if camp.get("status") == "active" else GREEN)
    kv("APK count",      camp.get("apk_count", "?"),        YELLOW)
    kv("Target brands",  ", ".join(camp.get("targeted_brands") or []), RED)
    kv("First seen",     str(camp.get("first_seen","?")),   DIM)
    kv("Last seen",      str(camp.get("last_seen","?")),    WHITE)

    if camp.get("summary"):
        print(f"\n    {DIM}Intelligence:{R}")
        for line in camp["summary"].split(". "):
            if line.strip():
                print(f"      · {line.strip()}.")


def show_ai_explanation(sha256: str):
    step(8, "AI Explanation (Investigator Mode)")
    data = api_get(f"/api/apk/{sha256}/explain?audience=investigator")
    summary = (data.get("data") or data).get("summary") or ""

    if summary:
        # Word-wrap to 60 chars
        words = summary.split()
        lines, line = [], []
        for w in words:
            if sum(len(x)+1 for x in line) + len(w) > 60:
                lines.append(" ".join(line))
                line = [w]
            else:
                line.append(w)
        if line:
            lines.append(" ".join(line))
        for l in lines:
            print(f"    {WHITE}{l}{R}")
    else:
        print(f"    {DIM}(LLM explanation not available — check ANTHROPIC_API_KEY){R}")


def show_ioc_export(sha256: str, campaign_id: str | None):
    step(9, "IOC Export — Ready for CERT-In")
    print(f"    {GREEN}Available export endpoints:{R}")
    kv("APK CSV",          f"GET /api/apk/{sha256[:16]}…/export?fmt=csv")
    kv("Campaign STIX2",   f"GET /api/campaigns/{str(campaign_id)[:16] if campaign_id else '?'}…/export?fmt=stix2")
    kv("HTML Report",      f"GET /api/campaigns/{str(campaign_id)[:16] if campaign_id else '?'}…/report")
    print(f"\n    {CYAN}Frontend URL:{R}  {FRONTEND_URL}/analyze/{sha256}")


def show_finale():
    banner("Demo Complete — Suraksha Platform")
    print(f"  {GREEN}✓{R}  APK analysis pipeline (8 stages)")
    print(f"  {GREEN}✓{R}  ML campaign clustering (HDBSCAN + TLSH)")
    print(f"  {GREEN}✓{R}  Fraud graph visualization (Sigma.js)")
    print(f"  {GREEN}✓{R}  Brand impersonation detection (phash)")
    print(f"  {GREEN}✓{R}  AI explanations (Claude claude-sonnet-4-20250514)")
    print(f"  {GREEN}✓{R}  IOC export (CSV, JSON, STIX2, TXT, HTML)")
    print(f"  {GREEN}✓{R}  Real-time alerts (WebSocket)")
    print(f"  {GREEN}✓{R}  Certstream domain monitoring")
    print(f"\n  {CYAN}Frontend: {FRONTEND_URL}{R}")
    print(f"  {CYAN}API docs:  {PLATFORM_API}/docs{R}\n")


# ── Main ──────────────────────────────────────────────────────────────────
def main():
    banner("Suraksha APK Fraud Intelligence — Live Demo Walkthrough")

    # Load sha256 from args or demo_results.json
    sha256 = None
    if len(sys.argv) > 1:
        sha256 = sys.argv[1].strip()
        print(f"  Using provided SHA-256: {sha256[:20]}…")
    else:
        results_path = Path("./demo_results.json")
        if results_path.exists():
            results = json.loads(results_path.read_text())
            completed = [r for r in results if r.get("status") == "ok" and r.get("risk_score")]
            if completed:
                top = max(completed, key=lambda r: r.get("risk_score", 0))
                sha256 = top["sha256"]
                print(f"  Using highest-risk APK from seed: {sha256[:20]}…")
                print(f"  Risk score: {RED}{top.get('risk_score', 0):.0f}/100{R} — {top.get('risk_level','?')}")

    if not sha256:
        sha256 = input(f"\n  {YELLOW}Enter APK sha256 to demo:{R} ").strip()
        if not sha256:
            print("No SHA-256 provided. Exiting.")
            sys.exit(1)

    # Fetch full report once
    print(f"\n  Fetching report…")
    report_data = api_get(f"/api/apk/{sha256}/report")
    apk = report_data.get("data") or report_data
    campaign_id = apk.get("campaign_id")

    # Walk through each step interactively
    pause("start walkthrough")
    show_apk_summary(apk)
    pause("risk factors")
    show_risk_factors(sha256)
    pause("permissions")
    show_permissions(sha256)
    pause("brand impersonation")
    show_brand_impersonation(sha256)
    pause("infrastructure")
    show_infrastructure(sha256)
    pause("graph expansion")
    show_graph_expansion(sha256)
    pause("campaign")
    show_campaign(sha256)
    pause("AI explanation")
    show_ai_explanation(sha256)
    pause("IOC export")
    show_ioc_export(sha256, campaign_id)
    pause("finish")
    show_finale()


if __name__ == "__main__":
    main()
