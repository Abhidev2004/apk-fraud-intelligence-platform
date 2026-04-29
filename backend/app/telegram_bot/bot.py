"""
bot.py — Telegram Userbot for APK Fraud Intelligence Platform.
"""
import asyncio
import io
import logging
import os
import sys
import time
from typing import Any

import httpx
from telethon import TelegramClient, events
from telethon.tl.types import DocumentAttributeFilename

logger = logging.getLogger("telegram_bot")
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

API_ID = int(os.environ.get("TELEGRAM_API_ID", "0"))
API_HASH = os.environ.get("TELEGRAM_API_HASH", "")
PLATFORM_URL = os.environ.get("PLATFORM_INTERNAL_URL", "http://backend:8001").rstrip("/")
POLL_INTERVAL = 10
POLL_TIMEOUT = 900  # 15 minutes

session_path = os.path.join(os.path.dirname(__file__), "session", "userbot")

_RISK_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

# --- Platform API Helpers ---

async def upload_to_platform(client: httpx.AsyncClient, apk_bytes: bytes, filename: str) -> dict:
    files = {"file": (filename, io.BytesIO(apk_bytes), "application/vnd.android.package-archive")}
    resp = await client.post(f"{PLATFORM_URL}/api/apk/upload", files=files, timeout=60)
    resp.raise_for_status()
    return resp.json()

async def poll_status(client: httpx.AsyncClient, sha256: str) -> dict | None:
    deadline = time.monotonic() + POLL_TIMEOUT
    while time.monotonic() < deadline:
        resp = await client.get(f"{PLATFORM_URL}/api/apk/{sha256}/status", timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            status = data.get("status", "")
            if status in ("complete", "failed"):
                return data
        await asyncio.sleep(POLL_INTERVAL)
    return None

async def get_report(client: httpx.AsyncClient, sha256: str) -> dict:
    resp = await client.get(f"{PLATFORM_URL}/api/apk/{sha256}/report", timeout=15)
    resp.raise_for_status()
    return resp.json().get("data", {})

# --- Formatters ---
def _format_report(sha256: str, report: dict, upload_status: str = "queued") -> str:
    risk_level  = report.get("risk_level") or "UNKNOWN"
    risk_score  = report.get("risk_score") or 0.0
    pkg         = report.get("package_name") or "unknown"
    app_name    = report.get("app_name") or "Unknown App"
    version     = report.get("version_name") or "?"
    campaign_id = report.get("campaign_id")

    emoji = _RISK_EMOJI.get(risk_level, "⚪")

    factors = report.get("risk_factors", [])
    factor_lines = ""
    for rf in sorted(factors, key=lambda x: x.get("score_contribution", 0), reverse=True)[:5]:
        pts = rf.get("score_contribution", 0)
        desc = rf.get("description", "")
        factor_lines += f"  • {desc} `(+{pts:.0f}pts)`\n"

    campaign_line = f"🔗 **Campaign:** `{campaign_id}`\n" if campaign_id else ""

    return f"""
{emoji} **APK ANALYSIS COMPLETE** {emoji}

📱 **App:** `{app_name}`
📦 **Package:** `{pkg}`
🔢 **Version:** `{version}`
🔑 **SHA256:** `{sha256[:16]}…`

━━━━━━━━━━━━━━━━━━━━━━
⚠️ **RISK LEVEL: {risk_level}**
📊 **Score: {risk_score:.0f}/100**
━━━━━━━━━━━━━━━━━━━━━━

{"🚨 **Risk Factors:**" if factor_lines else ""}
{factor_lines}
{campaign_line}
📥 **Full report:** `GET /api/apk/{sha256}/report`
""".strip()

def _format_queued(sha256: str, filename: str) -> str:
    return (
        f"⏳ **APK Received & Queued**\n\n"
        f"📄 File: `{filename}`\n"
        f"🔑 SHA256: `{sha256[:16]}…`\n\n"
        f"Analysis running… I'll reply when complete (up to 5 min)."
    )

def _format_duplicate(sha256: str, report: dict) -> str:
    risk_level = report.get("risk_level") or "UNKNOWN"
    risk_score = report.get("risk_score") or 0.0
    emoji = _RISK_EMOJI.get(risk_level, "⚪")
    return (
        f"♻️ **Already in database**\n\n"
        f"🔑 `{sha256[:16]}…`\n"
        f"{emoji} Risk: **{risk_level}** ({risk_score:.0f}/100)\n\n"
        f"Full report: `GET /api/apk/{sha256}/report`"
    )

# --- Event Handler ---
client = TelegramClient(session_path, API_ID, API_HASH)

@client.on(events.NewMessage)
async def my_event_handler(event):
    if not event.message.document:
        return

    # Check if document is an APK
    is_apk = False
    filename = "download.apk"
    mime_type = event.message.document.mime_type

    if mime_type == "application/vnd.android.package-archive":
        is_apk = True
        
    if event.message.document.attributes:
        for attr in event.message.document.attributes:
            if isinstance(attr, DocumentAttributeFilename):
                filename = attr.file_name
                if filename.lower().endswith(".apk"):
                    is_apk = True

    if not is_apk:
        return

    logger.info("[bot] Received APK file: %s", filename)
    reply = await event.reply(f"📥 Intercepted `{filename}`… downloading to sandbox.")

    try:
        # Download in memory
        apk_bytes = await client.download_media(event.message, file=bytes)
        logger.info("[bot] Downloaded %d bytes", len(apk_bytes))
        
        async with httpx.AsyncClient(verify=False) as http:
            upload_resp = await upload_to_platform(http, apk_bytes, filename)
            upload_data = upload_resp.get("data", {})
            sha256 = upload_data.get("sha256", "")
            status = upload_data.get("status", "")

            if not sha256:
                await reply.edit("❌ Platform returned no SHA256.")
                return

            if status == "duplicate":
                try:
                    report = await get_report(http, sha256)
                    await reply.edit(_format_duplicate(sha256, report))
                except Exception:
                    await reply.edit(f"♻️ Already in DB: `{sha256}`")
                return

            await reply.edit(_format_queued(sha256, filename))
            
            final_status = await poll_status(http, sha256)
            if final_status is None:
                await event.reply(f"⏰ Analysis still running for `{sha256[:16]}…`")
                return
                
            if final_status.get("status") == "failed":
                await event.reply(f"❌ Analysis failed for `{sha256[:16]}…`")
                return
                
            report = await get_report(http, sha256)
            await event.reply(_format_report(sha256, report))
            
    except Exception as exc:
        logger.error("Failed to process APK: %s", exc)
        await reply.edit(f"❌ Error processing APK: `{exc}`")

def main():
    if not API_ID or not API_HASH:
        logger.error("Missing TELEGRAM_API_ID or TELEGRAM_API_HASH")
        sys.exit(1)
        
    if not os.path.exists(session_path + ".session"):
        logger.error("No session found! Please run login.py interactively first.")
        sys.exit(1)

    logger.info("[bot] Starting Telegram Userbot...")
    client.start()
    client.run_until_disconnected()

if __name__ == '__main__':
    main()
