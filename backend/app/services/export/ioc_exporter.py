"""
ioc_exporter.py — Multi-format IOC export engine.

Supported formats:
  csv      Flat table, one IOC per row (TLP:AMBER header)
  json     Structured dict, SIEM-ingestible
  txt      Newline-separated values (firewall blocklist)
  stix2    STIX 2.1 bundle (indicators + threat-actor + campaign objects)
  html     Formatted HTML report (for CERT-In sharing)
"""
from __future__ import annotations

import csv
import io
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.apk_sample import APKSample
from app.models.campaign import Campaign
from app.models.certificate import Certificate
from app.models.url import ExtractedURL

logger = logging.getLogger(__name__)

# TLP header for all exports
TLP_HEADER = "TLP:AMBER — Shared under Traffic Light Protocol AMBER. Do not redistribute beyond your organisation without consent."

# ── IOC record type ───────────────────────────────────────────────────────
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_ioc(
    ioc_type: str,
    value: str,
    confidence: str = "HIGH",
    first_seen: str | None = None,
    last_seen: str | None = None,
    campaign: str = "",
    description: str = "",
    tlp: str = "AMBER",
) -> dict[str, str]:
    return {
        "ioc_type":   ioc_type,
        "value":      value,
        "confidence": confidence,
        "first_seen": first_seen or _now_iso(),
        "last_seen":  last_seen  or _now_iso(),
        "campaign":   campaign,
        "description": description,
        "tlp_level":  tlp,
    }


# ── Main exporter ─────────────────────────────────────────────────────────
class IOCExporter:

    async def _get_apk_iocs(self, apk: APKSample, campaign_label: str = "") -> list[dict]:
        """Collect all IOCs from a single APKSample ORM object."""
        iocs: list[dict] = []
        fs = apk.first_seen.isoformat() if hasattr(apk, "first_seen") and apk.first_seen else (
            apk.created_at.isoformat() if apk.created_at else None
        )
        ls = apk.updated_at.isoformat() if apk.updated_at else fs

        if apk.sha256:
            iocs.append(_make_ioc("sha256", apk.sha256, campaign=campaign_label,
                description=f"APK: {apk.app_name or apk.package_name or 'unknown'}",
                first_seen=fs, last_seen=ls))
        if apk.sha1:
            iocs.append(_make_ioc("sha1", apk.sha1, campaign=campaign_label,
                description=f"APK: {apk.app_name or 'unknown'}", first_seen=fs, last_seen=ls))
        if apk.md5:
            iocs.append(_make_ioc("md5", apk.md5, campaign=campaign_label,
                description=f"APK: {apk.app_name or 'unknown'}", first_seen=fs, last_seen=ls))
        if apk.tlsh_hash:
            iocs.append(_make_ioc("tlsh", apk.tlsh_hash, campaign=campaign_label,
                description="TLSH fuzzy hash for clustering", first_seen=fs, last_seen=ls))
        if apk.package_name:
            iocs.append(_make_ioc("package_name", apk.package_name, campaign=campaign_label,
                description="Android package name", first_seen=fs, last_seen=ls))

        # Certificates
        for cert in getattr(apk, "certificates", []):
            if cert.sha1_fingerprint:
                iocs.append(_make_ioc("cert_sha1", cert.sha1_fingerprint, campaign=campaign_label,
                    description=f"Signing cert: {cert.subject_cn or 'unknown CN'}",
                    confidence="HIGH", first_seen=fs, last_seen=ls))

        # Extracted URLs / domains
        ar = apk.analysis_results or {}
        for url in getattr(apk, "extracted_urls", []):
            iocs.append(_make_ioc("url", url.url, campaign=campaign_label,
                description=f"Extracted from APK, type={url.url_type}",
                confidence="MEDIUM", first_seen=fs, last_seen=ls))

        # C2 domains from analysis_results
        for domain in ar.get("c2_domains", []):
            iocs.append(_make_ioc("domain", domain, campaign=campaign_label,
                description="C2 domain extracted from APK", confidence="HIGH",
                first_seen=fs, last_seen=ls))

        return iocs

    # ── Campaign export ───────────────────────────────────────────────────────
    async def export_campaign_iocs(
        self,
        campaign_id: str | uuid.UUID,
        fmt: str = "csv",
        db: AsyncSession | None = None,
        campaign_obj: Campaign | None = None,
    ) -> bytes:
        """
        Export all IOCs for a campaign.

        Args:
            campaign_id: UUID of the campaign.
            fmt: "csv" | "json" | "txt" | "stix2" | "html"
            db: Async SQLAlchemy session (required if campaign_obj is None).
            campaign_obj: Pre-loaded Campaign ORM object (optional, skips DB query).
        """
        if campaign_obj is None and db is None:
            raise ValueError("Either db or campaign_obj must be provided.")

        if campaign_obj is None:
            result = await db.execute(
                select(Campaign)
                .where(Campaign.id == campaign_id)
                .options(
                    selectinload(Campaign.apk_samples).selectinload(APKSample.certificates),
                    selectinload(Campaign.apk_samples).selectinload(APKSample.extracted_urls),
                )
            )
            campaign_obj = result.scalar_one_or_none()
            if not campaign_obj:
                raise ValueError(f"Campaign {campaign_id} not found.")

        label = campaign_obj.label or str(campaign_id)
        all_iocs: list[dict] = []

        for apk in campaign_obj.apk_samples:
            all_iocs.extend(await self._get_apk_iocs(apk, campaign_label=label))

        # Add targeted brands as metadata rows
        for brand in (campaign_obj.targeted_brands or []):
            all_iocs.append(_make_ioc("targeted_brand", brand, campaign=label,
                description="Brand targeted by this campaign",
                confidence="HIGH"))

        if fmt == "csv":
            return self._to_csv(all_iocs, label)
        elif fmt == "json":
            return self._to_json(all_iocs, label, campaign_obj)
        elif fmt == "txt":
            return self._to_txt(all_iocs)
        elif fmt == "stix2":
            return self._to_stix2(all_iocs, label, campaign_obj)
        elif fmt == "html":
            return self._to_html_report(all_iocs, label, campaign_obj)
        else:
            raise ValueError(f"Unsupported format: {fmt}. Use csv, json, txt, stix2, html.")

    # ── Single APK export ─────────────────────────────────────────────────────
    async def export_apk_iocs(
        self,
        sha256: str,
        fmt: str = "csv",
        db: AsyncSession | None = None,
        apk_obj: APKSample | None = None,
    ) -> bytes:
        if apk_obj is None and db is None:
            raise ValueError("Either db or apk_obj must be provided.")

        if apk_obj is None:
            result = await db.execute(
                select(APKSample)
                .where(APKSample.sha256 == sha256)
                .options(
                    selectinload(APKSample.certificates),
                    selectinload(APKSample.extracted_urls),
                )
            )
            apk_obj = result.scalar_one_or_none()
            if not apk_obj:
                raise ValueError(f"APK {sha256} not found.")

        label = apk_obj.campaign.label if getattr(apk_obj, 'campaign', None) else ""
        iocs  = await self._get_apk_iocs(apk_obj, campaign_label=label)

        if fmt == "csv":
            return self._to_csv(iocs, label or sha256[:12])
        elif fmt == "json":
            return self._to_json(iocs, sha256[:12], None, apk_obj=apk_obj)
        elif fmt == "txt":
            return self._to_txt(iocs)
        else:
            raise ValueError(f"Unsupported format: {fmt}. Use csv, json, txt.")

    # ── Format serializers ────────────────────────────────────────────────────
    def _to_csv(self, iocs: list[dict], label: str) -> bytes:
        buf = io.StringIO()
        buf.write(f"# {TLP_HEADER}\n")
        buf.write(f"# Campaign: {label}\n")
        buf.write(f"# Generated: {_now_iso()}\n")
        buf.write(f"# Total IOCs: {len(iocs)}\n#\n")

        writer = csv.DictWriter(buf, fieldnames=[
            "ioc_type","value","confidence","first_seen","last_seen",
            "campaign","description","tlp_level"
        ])
        writer.writeheader()
        writer.writerows(iocs)
        return buf.getvalue().encode("utf-8")

    def _to_json(self, iocs: list[dict], label: str, campaign: Campaign | None, apk_obj: APKSample | None = None) -> bytes:
        payload: dict[str, Any] = {
            "schema_version": "1.1",
            "platform":       "APK Fraud Intelligence Platform",
            "tlp":            "AMBER",
            "generated_at":   _now_iso(),
            "campaign":       label,
            "total_iocs":     len(iocs),
        }

        # APK-level metadata envelope
        if apk_obj is not None:
            payload["apk_metadata"] = {
                "sha256":           getattr(apk_obj, "sha256", None),
                "sha1":             getattr(apk_obj, "sha1", None),
                "md5":              getattr(apk_obj, "md5", None),
                "app_name":         getattr(apk_obj, "app_name", None),
                "package_name":     getattr(apk_obj, "package_name", None),
                "version_name":     getattr(apk_obj, "version_name", None),
                "risk_score":       getattr(apk_obj, "risk_score", None),
                "risk_level":       getattr(apk_obj, "risk_level", None),
                "analysis_status":  getattr(apk_obj, "analysis_status", None),
                "first_seen":       apk_obj.created_at.isoformat() if getattr(apk_obj, "created_at", None) else None,
                "last_updated":     apk_obj.updated_at.isoformat() if getattr(apk_obj, "updated_at", None) else None,
            }

        if campaign:
            payload["campaign_meta"] = {
                "status":          campaign.status,
                "first_seen":      campaign.first_seen.isoformat() if campaign.first_seen else None,
                "last_seen":       campaign.last_seen.isoformat() if campaign.last_seen else None,
                "targeted_brands": campaign.targeted_brands or [],
                "summary":         campaign.summary,
            }

        # Group by IOC type for SIEM ingestibility
        grouped: dict[str, list[str]] = {}
        for ioc in iocs:
            grouped.setdefault(ioc["ioc_type"], []).append(ioc["value"])
        payload["iocs_by_type"] = grouped
        payload["iocs"]          = iocs

        return json.dumps(payload, indent=2, default=str).encode("utf-8")


    def _to_txt(self, iocs: list[dict]) -> bytes:
        lines = [f"# {TLP_HEADER}", f"# Generated: {_now_iso()}", ""]
        # Group: hashes first, then network IOCs
        for ioc_type in ["sha256","sha1","md5","tlsh","domain","url","ip","cert_sha1","package_name"]:
            vals = [i["value"] for i in iocs if i["ioc_type"] == ioc_type]
            if vals:
                lines.append(f"# --- {ioc_type.upper()} ---")
                lines.extend(vals)
                lines.append("")
        return "\n".join(lines).encode("utf-8")

    def _to_stix2(self, iocs: list[dict], label: str, campaign: Campaign | None) -> bytes:
        """
        Build a minimal STIX 2.1 bundle.
        Uses raw dicts (no stix2 library dependency) — valid STIX 2.1 JSON.
        """
        now      = _now_iso()
        bundle_id = f"bundle--{uuid.uuid4()}"
        objects: list[dict] = []

        # Campaign object
        if campaign:
            camp_obj = {
                "type": "campaign",
                "spec_version": "2.1",
                "id": f"campaign--{campaign.id}",
                "created": now,
                "modified": now,
                "name": label,
                "description": campaign.summary or f"Fraud campaign {label}",
                "first_seen": campaign.first_seen.isoformat() if campaign.first_seen else now,
                "last_seen": campaign.last_seen.isoformat() if campaign.last_seen else now,
                "object_marking_refs": ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"],
            }
            objects.append(camp_obj)

        # Indicators
        STIX_PATTERN_MAP = {
            "sha256":       lambda v: f"[file:hashes.'SHA-256' = '{v}']",
            "sha1":         lambda v: f"[file:hashes.'SHA-1' = '{v}']",
            "md5":          lambda v: f"[file:hashes.'MD5' = '{v}']",
            "domain":       lambda v: f"[domain-name:value = '{v}']",
            "url":          lambda v: f"[url:value = '{v}']",
            "ip":           lambda v: f"[ipv4-addr:value = '{v}']",
            "cert_sha1":    lambda v: f"[x509-certificate:hashes.'SHA-1' = '{v}']",
        }

        for ioc in iocs:
            pattern_fn = STIX_PATTERN_MAP.get(ioc["ioc_type"])
            if not pattern_fn:
                continue
            ind = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": ioc.get("first_seen", now),
                "modified": ioc.get("last_seen", now),
                "name": ioc["value"],
                "description": ioc.get("description", ""),
                "pattern": pattern_fn(ioc["value"]),
                "pattern_type": "stix",
                "valid_from": ioc.get("first_seen", now),
                "confidence": {"HIGH": 85, "MEDIUM": 60, "LOW": 30}.get(ioc.get("confidence","HIGH"), 85),
                "labels": ["malicious-activity", "fraud"],
                "object_marking_refs": ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"],
            }
            objects.append(ind)

        bundle = {
            "type": "bundle",
            "id": bundle_id,
            "objects": objects,
        }
        return json.dumps(bundle, indent=2, default=str).encode("utf-8")

    def _to_html_report(
        self,
        iocs: list[dict],
        label: str,
        campaign: Campaign | None,
    ) -> bytes:
        """Formatted HTML report for CERT-In sharing."""
        now_str    = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        status     = (campaign.status or "unknown").upper() if campaign else "N/A"
        brands_str = ", ".join(campaign.targeted_brands or []) if campaign else "N/A"
        summary    = (campaign.summary or "No AI summary available.") if campaign else ""
        first      = campaign.first_seen.strftime("%Y-%m-%d") if campaign and campaign.first_seen else "N/A"
        last       = campaign.last_seen.strftime("%Y-%m-%d")  if campaign and campaign.last_seen  else "N/A"

        # Group IOCs for display
        by_type: dict[str, list[str]] = {}
        for ioc in iocs:
            by_type.setdefault(ioc["ioc_type"], []).append(ioc["value"])

        def table_section(title: str, items: list[str], color: str) -> str:
            if not items:
                return ""
            rows = "".join(f"<tr><td style='font-family:monospace;font-size:13px;padding:6px 12px;border-bottom:1px solid #e5e7eb'>{v}</td></tr>" for v in items)
            return f"""
            <div style='margin-bottom:28px'>
              <h3 style='font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:{color};margin:0 0 10px'>{title}</h3>
              <table style='width:100%;border-collapse:collapse;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden'>
                <tbody>{rows}</tbody>
              </table>
            </div>"""

        ioc_sections = (
            table_section("File Hashes (SHA-256)", by_type.get("sha256", []),  "#ef4444") +
            table_section("File Hashes (SHA-1)",   by_type.get("sha1",   []),  "#f59e0b") +
            table_section("File Hashes (MD5)",      by_type.get("md5",    []),  "#f59e0b") +
            table_section("C2 Domains",             by_type.get("domain", []),  "#6366f1") +
            table_section("Network URLs",           by_type.get("url",    []),  "#6366f1") +
            table_section("IP Addresses",           by_type.get("ip",     []),  "#38bdf8") +
            table_section("Signing Certificates",   by_type.get("cert_sha1", []), "#a855f7") +
            table_section("Package Names",          by_type.get("package_name",[]), "#10b981") +
            table_section("Targeted Brands",        by_type.get("targeted_brand",[]), "#f59e0b")
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Threat Intelligence Report — {label}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f8fafc;color:#1e293b;padding:40px 20px}}
    .container{{max-width:880px;margin:0 auto;background:#fff;border-radius:12px;box-shadow:0 4px 24px rgba(0,0,0,.08);overflow:hidden}}
    .header{{background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%);color:#fff;padding:36px 40px}}
    .header h1{{font-size:22px;font-weight:700;letter-spacing:-.02em}}
    .header .meta{{font-size:13px;color:#94a3b8;margin-top:6px}}
    .tlp-badge{{display:inline-block;padding:4px 10px;background:#f59e0b;color:#000;font-size:11px;font-weight:700;border-radius:4px;margin-top:12px;letter-spacing:.05em}}
    .body{{padding:36px 40px}}
    .section{{margin-bottom:32px}}
    .section h2{{font-size:15px;font-weight:700;color:#0f172a;margin-bottom:14px;padding-bottom:8px;border-bottom:2px solid #f1f5f9}}
    .grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:28px}}
    .stat-box{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:16px;text-align:center}}
    .stat-box .val{{font-size:26px;font-weight:800;color:#6366f1}}
    .stat-box .lbl{{font-size:11px;color:#64748b;margin-top:4px;font-weight:500;text-transform:uppercase;letter-spacing:.05em}}
    .summary-box{{background:#f0f4ff;border-left:3px solid #6366f1;padding:16px 20px;border-radius:0 8px 8px 0;font-size:14px;line-height:1.7;color:#1e293b}}
    .actions{{display:flex;gap:12px;margin-top:28px;flex-wrap:wrap}}
    .btn{{padding:10px 20px;border-radius:8px;font-size:13px;font-weight:600;border:none;cursor:pointer}}
    .btn-primary{{background:#6366f1;color:#fff}}
    .btn-secondary{{background:#f1f5f9;color:#374151;border:1px solid #e5e7eb}}
    .footer{{background:#f8fafc;border-top:1px solid #e5e7eb;padding:20px 40px;text-align:center;font-size:12px;color:#94a3b8}}
    @media print{{body{{background:#fff;padding:0}}.container{{box-shadow:none;border-radius:0}}}}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="header h1">Threat Intelligence Report</div>
      <div class="meta">Campaign: <strong>{label}</strong> &nbsp;·&nbsp; Generated: {now_str}</div>
      <div class="tlp-badge">TLP:AMBER</div>
    </div>

    <div class="body">
      <!-- Summary stats -->
      <div class="section">
        <h2>Campaign Overview</h2>
        <div class="grid">
          <div class="stat-box"><div class="val">{len(by_type.get('sha256',[]))}</div><div class="lbl">APKs</div></div>
          <div class="stat-box"><div class="val">{status}</div><div class="lbl">Status</div></div>
          <div class="stat-box"><div class="val">{first} → {last}</div><div class="lbl">Active Period</div></div>
        </div>
        <table style="width:100%;font-size:13px;border-collapse:collapse">
          <tr><td style="padding:6px 0;color:#64748b;width:140px">Targeted Brands</td><td style="font-weight:500">{brands_str}</td></tr>
          <tr><td style="padding:6px 0;color:#64748b">Total IOCs</td><td style="font-weight:500">{len(iocs)}</td></tr>
          <tr><td style="padding:6px 0;color:#64748b">Domains / IPs</td><td style="font-weight:500">{len(by_type.get("domain",[]))} domains, {len(by_type.get("ip",[]))} IPs</td></tr>
        </table>
      </div>

      <!-- LLM summary -->
      {f'<div class="section"><h2>Campaign Intelligence</h2><div class="summary-box">{summary}</div></div>' if summary else ''}

      <!-- IOC tables -->
      <div class="section">
        <h2>Indicators of Compromise</h2>
        {ioc_sections}
      </div>

      <!-- Recommended actions -->
      <div class="section">
        <h2>Recommended Blocking Actions</h2>
        <ul style="font-size:14px;line-height:2;color:#374151;padding-left:20px">
          <li>Block all SHA-256 hashes at mobile device management (MDM) layer</li>
          <li>Add domains and IPs to DNS/firewall blocklists immediately</li>
          <li>Submit APK hashes to Google Play Protect and VirusTotal for community protection</li>
          <li>Alert affected financial institution security teams for user notification</li>
          <li>Report to CERT-In at <strong>incident@cert-in.org.in</strong> with this report attached</li>
        </ul>
      </div>
    </div>

    <div class="footer">
      Generated by Suraksha APK Fraud Intelligence Platform &nbsp;·&nbsp; CONFIDENTIAL — {TLP_HEADER}
    </div>
  </div>
</body>
</html>"""
        return html.encode("utf-8")


# Singleton
ioc_exporter = IOCExporter()
