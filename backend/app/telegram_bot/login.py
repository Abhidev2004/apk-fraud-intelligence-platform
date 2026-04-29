import os
import sys
from telethon.sync import TelegramClient

# Make sure we load the exact same API credentials
API_ID = int(os.environ.get("TELEGRAM_API_ID", "0"))
API_HASH = os.environ.get("TELEGRAM_API_HASH", "")

if not API_ID or not API_HASH:
    print("❌ TELEGRAM_API_ID or TELEGRAM_API_HASH not set in environment.")
    print("Make sure you are running this via Docker, e.g.:")
    print("  docker compose run --rm -it telegram_bot python -m app.telegram_bot.login")
    sys.exit(1)

# We store the session in the mounted volume /app/session
# so it persists across container restarts.
session_path = os.path.join(os.path.dirname(__file__), "session", "userbot")
os.makedirs(os.path.dirname(session_path), exist_ok=True)

print("\n🔒 --- Telegram Userbot Authentication ---\n")
print("This will log the platform into your personal Telegram account.")
print("The session will be saved to: ", session_path + ".session")
print("------------------------------------------\n")

client = TelegramClient(session_path, API_ID, API_HASH)

# The client.start() method will automatically prompt for:
# - Phone number
# - OTP Code sent to Telegram
# - 2FA Password (if enabled)
client.start()

print("\n✅ Successfully authenticated!")
print("The session file has been generated and saved.")
print("You can now start the bot normally in the background with:")
print("  docker compose up -d telegram_bot")
