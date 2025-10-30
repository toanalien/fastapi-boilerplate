import os
from typing import List

from dotenv import load_dotenv


load_dotenv()


def _get_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _split_csv(value: str | None, default: List[str] | None = None) -> List[str]:
    if not value:
        return default or []
    return [p.strip() for p in value.split(",") if p.strip()]


ISSUER = os.getenv("AUTH_ISSUER", "no102-app")
ACCESS_TTL_SECONDS = int(os.getenv("AUTH_ACCESS_TTL_SECONDS", "900"))
REFRESH_TTL_SECONDS = int(os.getenv("AUTH_REFRESH_TTL_SECONDS", "1209600"))

PROTECT_ALL = _get_bool(os.getenv("AUTH_PROTECT_ALL"), default=False)
PROTECTED_PATH_PREFIXES = _split_csv(os.getenv("AUTH_PROTECTED_PATH_PREFIXES"), default=["/plugins/auth/protected"])
EXCLUDE_PATHS = _split_csv(os.getenv("AUTH_EXCLUDE_PATHS"), default=["/health", "/plugins/auth/login", "/plugins/auth/refresh"])

PRIVATE_KEY_PATH = os.getenv("AUTH_JWT_PRIVATE_KEY_PATH")
PUBLIC_KEY_PATH = os.getenv("AUTH_JWT_PUBLIC_KEY_PATH")
PRIVATE_KEY_PEM = os.getenv("AUTH_JWT_PRIVATE_KEY_PEM")
PUBLIC_KEY_PEM = os.getenv("AUTH_JWT_PUBLIC_KEY_PEM")

# Demo credentials (optional for plug-and-play)
DEMO_USERNAME = os.getenv("AUTH_DEMO_USERNAME")
DEMO_PASSWORD = os.getenv("AUTH_DEMO_PASSWORD")