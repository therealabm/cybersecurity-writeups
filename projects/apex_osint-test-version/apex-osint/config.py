"""APEX OSINT — global konfiguratsiya."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

TOKEN = os.getenv("APEX_TOKEN", "8951058312:AAEEp_KQFPRTpWeHlClHhvPtiRPffhfJh_s")

# 0 = egasi avtomatik aniqlansin (birinchi /start yuborgan foydalanuvchi)
OWNER_ID = int(os.getenv("APEX_OWNER_ID", "0"))
ADMIN_IDS = [int(x) for x in os.getenv("APEX_ADMINS", "").split(",") if x.strip()]

DB_PATH = BASE_DIR / "data" / "apex.db"
LOG_DIR = BASE_DIR / "data" / "logs"
LOG_FILE = LOG_DIR / "apex.log"
TMP_DIR = BASE_DIR / "data" / "tmp"

IG_SESSION = os.getenv("IG_SESSION", "")
PROXY = os.getenv("APEX_PROXY", "")

BOT_NAME = "APEX OSINT"
BOT_BY = "powered by Abdullajanov"
VERSION = "2.0.0"
