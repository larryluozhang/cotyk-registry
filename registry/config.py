import json
import os

# Online window: a bridge with no heartbeat for 90s is treated as offline.
ONLINE_WINDOW_SECONDS = 90

# Heartbeat timestamp freshness: reject replays older/newer than this.
HEARTBEAT_TS_TOLERANCE_SECONDS = 60

DEFAULT_DB_PATH = "registry.db"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9400

# Rate limits (requests per 60s sliding window, per client IP).
RATE_LIMIT_GENERAL = 120
RATE_LIMIT_REGISTER = 30
RATE_WINDOW_SECONDS = 60

# Host directory cache TTL, keyed by realm_id. Mutations invalidate.
DIRECTORY_CACHE_TTL_SECONDS = 5


def env(name, default=None):
    return os.environ.get(name, default)


def owner_token():
    """Bearer token for DELETE (Owner credential). Unset disables deletion."""
    return env("REGISTRY_OWNER_TOKEN")


def realm_member_token():
    """Optional bearer token required for directory GET when configured."""
    return env("REGISTRY_MEMBER_TOKEN")


def realm_service_tokens():
    """Realm-bound service credentials as JSON: {realm_id: bearer_token}."""
    raw = env("REGISTRY_REALM_TOKENS")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def default_realm_id():
    """Realm bound to the transitional REGISTRY_MEMBER_TOKEN."""
    return env("REGISTRY_DEFAULT_REALM_ID")
