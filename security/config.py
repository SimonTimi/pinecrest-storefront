"""Secret and runtime configuration (US-08 AC-1, AC-4).

Secrets are read only from environment variables. A local `.env` file (git-ignored)
is loaded into the environment for convenience; run `python generate_secrets.py`
to create one. The application refuses to start if a secret is missing, too
short, or a known default value.
"""
import base64
import binascii
import os

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)

WEAK_VALUES = {"", "changeme", "change-me", "secret", "password", "dev", "default",
               "pinecrest-dev-key", "test", "example", "your-secret-key"}


class ConfigError(RuntimeError):
    pass


def _require_secret_key():
    value = os.environ.get("PINECREST_SECRET_KEY", "")
    if value.strip().lower() in WEAK_VALUES:
        raise ConfigError("PINECREST_SECRET_KEY is missing or set to a default value")
    if len(value) < 32:
        raise ConfigError("PINECREST_SECRET_KEY must be at least 32 characters")
    if len(set(value)) < 16:  # v2 (T-08-4f): reject long but non-random keys, as for the card key
        raise ConfigError("PINECREST_SECRET_KEY looks like a placeholder, not a random key")
    return value


def _require_card_key():
    value = os.environ.get("CARD_ENCRYPTION_KEY", "")
    if value.strip().lower() in WEAK_VALUES:
        raise ConfigError("CARD_ENCRYPTION_KEY is missing or set to a default value")
    try:
        key = base64.urlsafe_b64decode(value)
    except (binascii.Error, ValueError):
        raise ConfigError("CARD_ENCRYPTION_KEY must be base64 (generate_secrets.py creates one)")
    if len(key) != 32:
        raise ConfigError("CARD_ENCRYPTION_KEY must decode to 32 bytes (AES-256)")
    if len(set(key)) < 8:
        raise ConfigError("CARD_ENCRYPTION_KEY looks like a placeholder, not a random key")
    return key


def load_config():
    """Return a dict of validated settings, or raise ConfigError."""
    https = os.environ.get("PINECREST_HTTP", "0") != "1"
    return {
        "SECRET_KEY": _require_secret_key(),
        "CARD_KEY": _require_card_key(),
        "DATABASE": os.environ.get("DATABASE", os.path.join(BASE_DIR, "data", "shop.db")),
        "SECURITY_LOG": os.environ.get("SECURITY_LOG", os.path.join(BASE_DIR, "data", "security.log")),
        "HTTPS": https,
        "HOST": os.environ.get("PINECREST_HOST", "127.0.0.1"),
        "PORT": int(os.environ.get("PORT", "5000")),
    }
