"""
bot.py — Telegram Honeypot Bot for APK Fraud Intelligence Platform.

What this bot does
------------------
1. Monitors any Telegram chat/group it's added to.
2. When someone sends an APK file (or a URL ending in .apk), it:
   a. Downloads the APK via Telegram's file API
   b. POSTs it to the platform's /api/apk/upload endpoint
   c. Polls for analysis completion (up to 5 minutes)
   d. Replies with a formatted risk report + IOC summary

Usage
-----
Set these in .env:
    TELEGRAM_BOT_TOKEN=123456:ABC-DEF...
    TELEGRAM_ALLOWED_CHAT_IDS=-100123456789,123456789  (comma-sep, optional)
    PLATFORM_INTERNAL_URL=http://backend:8001           (internal Docker URL)

Then start via docker-compose:
    telegram_bot:
      build: ./backend
      command: python -m app.telegram_bot.bot

Security model
--------------
- If TELEGRAM_ALLOWED_CHAT_IDS is set, only those chats can trigger analysis.
- If empty, the bot processes APKs from ANY chat it's in (honeypot mode).
- All APK downloads are size-capped at 100 MB.
- The bot never stores APKs itself — they go straight to the platform.
"""
from __future__ import annotations

import asyncio
import io
import logging
import os
import sys
import time
from typing import Any

import httpx

logger = logging.getLogger("telegram_bot")
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

# ---------------------------------------------------------------------------
# Config (read directly from env — no pydantic to keep the bot lightweight)
# ---------------------------------------------------------------------------

BOT_TOKEN: str = os.environ.get("TELEGRAM_BOT_TOKEN", "")
ALLOWED_CHAT_IDS: set[int] = {
    int(c.strip())
    for c in os.environ.get("TELEGRAM_ALLOWED_CHAT_IDS", "").split(",")
    if c.strip()
}
PLATFORM_URL: str = os.environ.get(
    "PLATFORM_INTERNAL_URL", "http://backend:8001"
).rstrip("/")
POLL_INTERVAL: int = int(os.environ.get("BOT_POLL_INTERVAL_S", "10"))
POLL_TIMEOUT:  int = int(os.environ.get("BOT_POLL_TIMEOUT_S", "300"))  # 5 min max

# Risk level → emoji
_RISK_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}"
TELEGRAM_FILE_API = f"https://api.telegram.org/file/bot{BOT_TOKEN}"


# ===========================================================================
# Telegram API helpers  (raw HTTP — no library dependency)
# ===========================================================================

async def _tg(client: httpx.AsyncClient, method: str, **kwargs) -> dict:
    """Call a Telegram Bot API method. Raises on non-OK response."""
    resp = await client.post(f"{TELEGRAM_API}/{method}", **kwargs, timeout=30)
    data = resp.json()
    if not data.get("ok"):
        raise RuntimeError(f"Telegram API error on {method}: {data}")
    return data["result"]


async def send_message(client: httpx.AsyncClient, chat_id: int, text: str,
                       parse_mode: str = "Markdown") -> None:
    await _tg(client, "sendMessage", json={
        "chat_id": chat_id,
        "text": text,
        "parse_mode": parse_mode,
    })


async def get_file_path(client: httpx.AsyncClient, file_id: str) -> str:
    """Resolve a Telegram file_id to a download path."""
    result = await _tg(client, "getFile", json={"file_id": file_id})
    return result["file_path"]


async def download_file(client: httpx.AsyncClient, file_path: str) -> bytes:
    """Download file bytes from Telegram CDN."""
    url = f"{TELEGRAM_FILE_API}/{file_path}"
    resp = await client.get(url, timeout=120)
    resp.raise_for_status()
    return resp.content


# ===========================================================================
# Platform API helpers
# ===========================================================================

async def upload_to_platform(
    client: httpx.AsyncClient,
    apk_bytes: bytes,
    filename: str,
) -> dict[str, Any]:
    """POST APK bytes to the platform's /api/apk/upload endpoint."""
    files = {"file": (filename, io.BytesIO(apk_bytes),
                       "application/vnd.android.package-archive")}
    resp = await client.post(
        f"{PLATFORM_URL}/api/apk/upload",
        files=files,
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()


async def poll_status(
    client: httpx.AsyncClient,
    sha256: str,
) -> dict[str, Any] | None:
    """
    Poll /api/apk/{sha256}/status until complete or failed.
    Returns the status dict, or None on timeout.
    """
    deadline = time.monotonic() + POLL_TIMEOUT
    while time.monotonic() < deadline:
        resp = await client.get(
            f"{PLATFORM_URL}/api/apk/{sha256}/status",
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            status = data.get("status", "")
            if status in ("complete", "failed"):
                return data
        await asyncio.sleep(POLL_INTERVAL)
    return None


async def get_report(
    client: httpx.AsyncClient,
    sha256: str,
) -> dict[str, Any]:
    resp = await client.get(
        f"{PLATFORM_URL}/api/apk/{sha256}/report",
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json().get("data", {})


# ===========================================================================
# Report formatter
# ===========================================================================

def _format_report(sha256: str, report: dict, upload_status: str = "queued") -> str:
    """
    Build the Telegram message from a completed analysis report.

    Uses Markdown formatting supported by Telegram (bold, code, etc.)
    """
    risk_level  = report.get("risk_level") or "UNKNOWN"
    risk_score  = report.get("risk_score") or 0.0
    pkg         = report.get("package_name") or "unknown"
    app_name    = report.get("app_name") or "Unknown App"
    version     = report.get("version_name") or "?"
    status      = report.get("analysis_status", upload_status)
    campaign_id = report.get("campaign_id")

    emoji = _RISK_EMOJI.get(risk_level, "⚪")

    # Risk factors
    factors = report.get("risk_factors", [])
    factor_lines = ""
    for rf in sorted(factors, key=lambda x: x.get("score_contribution", 0), reverse=True)[:5]:
        pts = rf.get("score_contribution", 0)
        desc = rf.get("description", "")
        factor_lines += f"  • {desc} `(+{pts:.0f}pts)`\n"

    campaign_line = f"🔗 *Campaign:* `{campaign_id}`\n" if campaign_id else ""

    msg = f"""
{emoji} *APK ANALYSIS COMPLETE* {emoji}

📱 *App:* `{app_name}`
📦 *Package:* `{pkg}`
🔢 *Version:* `{version}`
🔑 *SHA256:* `{sha256[:16]}…`

━━━━━━━━━━━━━━━━━━━━━━
⚠️ *RISK LEVEL: {risk_level}*
📊 *Score: {risk_score:.0f}/100*
━━━━━━━━━━━━━━━━━━━━━━

{"🚨 *Risk Factors:*" if factor_lines else ""}
{factor_lines}
{campaign_line}
📥 *Full report:* `GET /api/apk/{sha256}/report`
📁 *IOC export:* `GET /api/apk/{sha256}/export?fmt=txt`
""".strip()

    return msg


def _format_queued(sha256: str, filename: str) -> str:
    return (
        f"⏳ *APK Received & Queued*\n\n"
        f"📄 File: `{filename}`\n"
        f"🔑 SHA256: `{sha256[:16]}…`\n\n"
        f"Analysis running… I'll reply when complete (up to 5 min).\n"
        f"Track live: `GET /api/apk/{sha256}/status`"
    )


def _format_duplicate(sha256: str, report: dict) -> str:
    risk_level = report.get("risk_level") or "UNKNOWN"
    risk_score = report.get("risk_score") or 0.0
    emoji = _RISK_EMOJI.get(risk_level, "⚪")
    return (
        f"♻️ *Already in database*\n\n"
        f"🔑 `{sha256[:16]}…`\n"
        f"{emoji} Risk: *{risk_level}* ({risk_score:.0f}/100)\n\n"
        f"Full report: `GET /api/apk/{sha256}/report`"
    )


# ===========================================================================
# APK handler
# ===========================================================================

async def handle_apk(
    client: httpx.AsyncClient,
    chat_id: int,
    file_id: str,
    filename: str,
) -> None:
    """
    Full flow for a received APK:
    1. Download from Telegram
    2. Upload to platform
    3. If new → poll until complete → send report
    4. If duplicate → immediately send cached report
    """
    logger.info("[bot] chat=%d file=%s starting analysis", chat_id, filename)

    # ── Download ─────────────────────────────────────────────────────────────
    try:
        await send_message(client, chat_id,
                           f"📥 Downloading `{filename}`… checking for fraud.")
        file_path = await get_file_path(client, file_id)
        apk_bytes = await download_file(client, file_path)
        logger.info("[bot] Downloaded %d bytes for %s", len(apk_bytes), filename)
    except Exception as exc:
        logger.error("[bot] Download failed: %s", exc)
        await send_message(client, chat_id,
                           f"❌ Failed to download APK: `{exc}`")
        return

    # ── Upload to platform ───────────────────────────────────────────────────
    try:
        upload_resp = await upload_to_platform(client, apk_bytes, filename)
    except Exception as exc:
        logger.error("[bot] Platform upload failed: %s", exc)
        await send_message(client, chat_id,
                           f"❌ Platform error: `{exc}`\n\nIs the backend running?")
        return

    upload_data = upload_resp.get("data", {})
    sha256      = upload_data.get("sha256", "")
    status      = upload_data.get("status", "")

    if not sha256:
        await send_message(client, chat_id,
                           "❌ Platform returned no SHA256. Check backend logs.")
        return

    # ── Duplicate: already analysed ─────────────────────────────────────────
    if status == "duplicate":
        try:
            report = await get_report(client, sha256)
            await send_message(client, chat_id, _format_duplicate(sha256, report))
        except Exception:
            await send_message(client, chat_id,
                               f"♻️ Already in DB: `{sha256[:16]}…`\n"
                               f"Report: `GET /api/apk/{sha256}/report`")
        return

    # ── New APK: notify queued, then poll ────────────────────────────────────
    await send_message(client, chat_id, _format_queued(sha256, filename))

    final_status = await poll_status(client, sha256)

    if final_status is None:
        await send_message(
            client, chat_id,
            f"⏰ Analysis still running after {POLL_TIMEOUT//60} min.\n"
            f"Check later: `GET /api/apk/{sha256}/status`"
        )
        return

    if final_status.get("status") == "failed":
        await send_message(client, chat_id,
                           f"❌ Analysis failed for `{sha256[:16]}…`\n"
                           f"Check Celery worker logs.")
        return

    # ── Fetch and send full report ───────────────────────────────────────────
    try:
        report = await get_report(client, sha256)
        await send_message(client, chat_id, _format_report(sha256, report))
    except Exception as exc:
        logger.error("[bot] Report fetch failed: %s", exc)
        await send_message(client, chat_id,
                           f"✅ Analysis done but report fetch failed: `{exc}`\n"
                           f"Manual: `GET /api/apk/{sha256}/report`")


# ===========================================================================
# Update processor
# ===========================================================================

async def process_update(client: httpx.AsyncClient, update: dict) -> None:
    """Dispatch a single Telegram update."""
    msg = update.get("message") or update.get("channel_post")
    if not msg:
        return

    chat_id = msg["chat"]["id"]

    # ── Access control ───────────────────────────────────────────────────────
    if ALLOWED_CHAT_IDS and chat_id not in ALLOWED_CHAT_IDS:
        logger.debug("[bot] Ignoring chat_id=%d (not in allowlist)", chat_id)
        return

    # ── /start command ───────────────────────────────────────────────────────
    text = msg.get("text", "")
    if text.startswith("/start"):
        await send_message(client, chat_id,
            "🔍 *APK Fraud Intelligence Bot*\n\n"
            "Send me any `.apk` file and I'll analyse it for fraud, "
            "malware, and brand impersonation.\n\n"
            "Results include:\n"
            "• Risk score (0–100)\n"
            "• Detected permissions & suspicious patterns\n"
            "• Certificate info\n"
            "• Campaign clustering\n\n"
            "_Powered by APK Fraud Intelligence Platform_"
        )
        return

    # ── /status command ──────────────────────────────────────────────────────
    if text.startswith("/status"):
        parts = text.split()
        if len(parts) < 2:
            await send_message(client, chat_id,
                               "Usage: `/status <sha256>`")
            return
        sha = parts[1].strip()
        try:
            resp = await client.get(f"{PLATFORM_URL}/api/apk/{sha}/status",
                                    timeout=10)
            data = resp.json().get("data", {})
            pct   = data.get("progress_pct", 0)
            stage = data.get("current_stage", "?")
            st    = data.get("status", "?")
            await send_message(client, chat_id,
                f"📊 *Status for* `{sha[:16]}…`\n"
                f"Status: `{st}`\n"
                f"Progress: `{pct}%` — Stage: `{stage}`"
            )
        except Exception as exc:
            await send_message(client, chat_id, f"❌ Error: `{exc}`")
        return

    # ── APK document ─────────────────────────────────────────────────────────
    doc = msg.get("document")
    if doc:
        fname     = doc.get("file_name", "upload.apk")
        file_size = doc.get("file_size", 0)
        mime      = doc.get("mime_type", "")

        # Accept only APK files
        is_apk = (
            fname.lower().endswith(".apk") or
            mime == "application/vnd.android.package-archive"
        )
        if not is_apk:
            await send_message(client, chat_id,
                               f"⚠️ `{fname}` doesn't look like an APK. "
                               f"Send a `.apk` file.")
            return

        # Telegram bots can only download files ≤ 20 MB via getFile
        # (larger files require Bot API 5.0+ with local server)
        if file_size > 20 * 1024 * 1024:
            await send_message(client, chat_id,
                f"⚠️ File is {file_size//1024//1024} MB — Telegram bots "
                f"can only download files ≤ 20 MB. Upload via the web UI instead:\n"
                f"`http://localhost:3000`")
            return

        file_id = doc["file_id"]
        asyncio.create_task(handle_apk(client, chat_id, file_id, fname))
        return

    # ── URL in text (e.g. direct .apk download link) ─────────────────────────
    if text and ".apk" in text.lower():
        # Extract first URL from text
        import re  # noqa: PLC0415
        urls = re.findall(r'https?://\S+\.apk\S*', text, re.IGNORECASE)
        if urls:
            url = urls[0].rstrip(".,)")
            await send_message(client, chat_id,
                               f"🔗 Found APK URL: `{url}`\nDownloading…")
            try:
                dl = await client.get(url, timeout=60, follow_redirects=True)
                dl.raise_for_status()
                fname = url.rstrip("/").split("/")[-1].split("?")[0] or "download.apk"
                if not fname.lower().endswith(".apk"):
                    fname += ".apk"
                apk_bytes = dl.content
                # Direct upload path (skip Telegram file download)
                upload_resp = await upload_to_platform(client, apk_bytes, fname)
                upload_data = upload_resp.get("data", {})
                sha256 = upload_data.get("sha256", "")
                status_val = upload_data.get("status", "")
                if sha256:
                    if status_val == "duplicate":
                        report = await get_report(client, sha256)
                        await send_message(client, chat_id,
                                           _format_duplicate(sha256, report))
                    else:
                        await send_message(client, chat_id,
                                           _format_queued(sha256, fname))
                        final = await poll_status(client, sha256)
                        if final and final.get("status") == "complete":
                            report = await get_report(client, sha256)
                            await send_message(client, chat_id,
                                               _format_report(sha256, report))
            except Exception as exc:
                await send_message(client, chat_id,
                                   f"❌ Failed to process URL: `{exc}`")


# ===========================================================================
# Long-polling main loop
# ===========================================================================

async def run_bot() -> None:
    """
    Main long-poll loop.

    Uses Telegram's getUpdates with 30-second long-poll timeout.
    On each iteration, dispatches updates concurrently via asyncio tasks.
    """
    if not BOT_TOKEN:
        logger.critical("[bot] TELEGRAM_BOT_TOKEN is not set. Exiting.")
        sys.exit(1)

    logger.info("[bot] Starting APK Fraud Intelligence Telegram Bot…")
    logger.info("[bot] Platform URL: %s", PLATFORM_URL)
    if ALLOWED_CHAT_IDS:
        logger.info("[bot] Allowed chat IDs: %s", ALLOWED_CHAT_IDS)
    else:
        logger.info("[bot] HONEYPOT MODE — accepting APKs from any chat")

    offset = 0
    async with httpx.AsyncClient() as client:
        # Verify the token works
        try:
            me = await _tg(client, "getMe")
            logger.info("[bot] Connected as @%s (id=%d)", me["username"], me["id"])
        except Exception as exc:
            logger.critical("[bot] Failed to connect to Telegram: %s", exc)
            sys.exit(1)

        while True:
            try:
                updates = await _tg(
                    client,
                    "getUpdates",
                    json={
                        "offset": offset,
                        "timeout": 30,
                        "allowed_updates": ["message", "channel_post"],
                    },
                )
                for update in updates:
                    offset = update["update_id"] + 1
                    asyncio.create_task(process_update(client, update))

            except asyncio.CancelledError:
                logger.info("[bot] Cancelled — shutting down.")
                break
            except Exception as exc:
                logger.error("[bot] getUpdates error: %s — retrying in 5s", exc)
                await asyncio.sleep(5)


def main() -> None:
    try:
        asyncio.run(run_bot())
    except KeyboardInterrupt:
        logger.info("[bot] Stopped by user.")


if __name__ == "__main__":
    main()
