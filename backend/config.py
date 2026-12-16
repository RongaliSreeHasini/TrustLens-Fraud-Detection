"""Application configuration for TRUSTLENS."""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = Path(os.getenv("TRUSTLENS_DB_PATH", str(DATABASE_DIR / "trustlens.db")))
FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATE_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"


class Config:
    """Flask and analysis engine configuration."""

    SECRET_KEY = os.getenv("SECRET_KEY", "trustlens-dev-secret-key")
    JSON_SORT_KEYS = False

    # Database
    DATABASE_PATH = str(DATABASE_PATH)

    # Network & Intelligence timeouts
    REQUEST_TIMEOUT_SECONDS = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "5"))
    ENABLE_LIVE_NETWORK_CHECKS = os.getenv("ENABLE_LIVE_NETWORK_CHECKS", "true").lower() in (
        "1",
        "true",
        "yes",
        "on",
    )

    # Optional Threat Intelligence API keys
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
