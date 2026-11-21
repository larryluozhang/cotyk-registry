import secrets
import time

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, constr

import registry.config as cfg
from registry.db import Database
from registry.security import (
    RateLimiter,
    check_heartbeat_ts,
    heartbeat_signing_bytes,
    register_signing_bytes,
    validate_endpoint,
    verify_signature,
)


class RegisterRequest(BaseModel):
    realm_id: constr(min_length=1, max_length=128)
    bridge_id: constr(min_length=1, max_length=128)
    host_name: constr(min_length=1, max_length=255)
    endpoint: constr(min_length=1, max_length=512)
    public_key: constr(min_length=64, max_length=66)
    capabilities: dict = Field(default_factory=dict)
    signature: constr(min_length=128, max_length=132)


class HeartbeatRequest(BaseModel):
    bridge_id: constr(min_length=1, max_length=128)
    status: constr(min_length=1, max_length=32)
    ts: int
    signature: constr(min_length=128, max_length=132)


def _client_ip(request):
    return request.client.host if request.client else "unknown"


def _auth_bearer(authorization, expected):
    if not expected:
        return False
    if not authorization or not authorization.startswith("Bearer "):
        return False
    return secrets.compare_digest(authorization[7:], expected)


def create_app(db_path=None):
    app = FastAPI(title="COTYK Bridge Registry", version="0.1.0")
    db = Database(db_path or cfg.env("REGISTRY_DB_PATH", cfg.DEFAULT_DB_PATH))
    limiter = RateLimiter()
    app.state.db = db
    app.state.directory_cache = {}
    owner_token = cfg.owner_token()
    member_token = cfg.realm_member_token()
    service_tokens = cfg.realm_service_tokens()
    default_realm = cfg.default_realm_id()
    directory_cache = app.state.directory_cache

    def guard(request, scope, limit):
        if not limiter.allow(scope, _client_ip(request), limit):
            raise HTTPException(status_code=429, detail="rate limit exceeded")

    def resolve_service_realm(authorization):
        """Map a bearer credential to its bound realm, or None.

        Realm-bound service tokens take precedence; the transitional member
        token is pinned to the configured default realm (ADR-REALM-v1 D3:
        tokens are audience-scoped and never float across realms).
        """
        if not authorization or not authorization.startswith("Bearer "):
            return None
        token = authorization[7:]
        for realm_id, value in service_tokens.items():
            if secrets.compare_digest(token, value):
                return realm_id
        if member_token and secrets.compare_digest(token, member_token):
            return default_realm
        return None

    def invalidate_directory_cache(realm_id=None):
        if realm_id is None:
            directory_cache.clear()
        else:
            directory_cache.pop(realm_id, None)

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "time": int(time.time())}

    @app.post("/api/v1/bridges/register")
    def register(body: RegisterRequest, request: Request):
        guard(request, "register", cfg.RATE_LIMIT_REGISTER)
        if not validate_endpoint(body.endpoint):
            raise HTTPException(status_code=400, detail="invalid endpoint")
        signing = register_signing_bytes(
            body.realm_id, body.bridge_id, body.host_name,
            body.endpoint, body.public_key, body.capabilities,
        )
        if not verify_signature(body.public_key, signing, body.signature):
            raise HTTPException(status_code=401, detail="invalid signature")
        existing = db.get(body.bridge_id)
        if existing and existing["realm_id"] != body.realm_id:
            # A bridge is bound to its realm at first registration; moving
            # realms requires explicit Owner-level re-pairing, not a signed
            # re-register (ADR-REALM-v1 Realm Fence, bridge_registrations).
            raise HTTPException(status_code=403, detail="bridge bound to another realm")
        seq = db.register(body.dict())
        invalidate_directory_cache(body.realm_id)
        return {"ok": True, "registration_seq": seq}

    @app.post("/api/v1/bridges/heartbeat")
    def heartbeat(body: HeartbeatRequest, request: Request):
        guard(request, "heartbeat", cfg.RATE_LIMIT_GENERAL)
        record = db.get(body.bridge_id)
        if not record:
            raise HTTPException(status_code=404, detail="unknown bridge")
        if not check_heartbeat_ts(body.ts):
            raise HTTPException(status_code=401, detail="stale timestamp")
        signing = heartbeat_signing_bytes(body.bridge_id, body.status, body.ts)
        if not verify_signature(record["public_key"], signing, body.signature):
            raise HTTPException(status_code=401, detail="invalid signature")
        if not db.heartbeat(body.bridge_id, body.status):
            raise HTTPException(status_code=404, detail="unknown bridge")
        invalidate_directory_cache(record["realm_id"])
        return {"ok": True}

    @app.get("/api/v1/realms/{realm_id}/bridges")
    def realm_bridges(realm_id: str, request: Request,
                      authorization: str = Header(default=None)):
        guard(request, "directory", cfg.RATE_LIMIT_GENERAL)
        token_realm = resolve_service_realm(authorization)
        if token_realm is None:
            raise HTTPException(status_code=401, detail="service credential required")
        if token_realm != realm_id:
            # T4: cross-realm directory access answers as if the realm does
            # not exist, so nothing (including its existence) leaks.
            raise HTTPException(status_code=404, detail="realm not found")
        now = int(time.time())
        cached = directory_cache.get(realm_id)
        if cached and cached[0] > now:
            return cached[1]
        bridges = []
        for row in db.list_by_realm(realm_id):
            online = (now - row["last_seen"]) <= cfg.ONLINE_WINDOW_SECONDS
            bridges.append({
                "bridge_id": row["bridge_id"],
                "host_name": row["host_name"],
                "endpoint": row["endpoint"],
                "public_key": row["public_key"],
                "capabilities": row["capabilities"],
                "status": "online" if online else "offline",
                "last_seen": row["last_seen"],
                "registration_seq": row["registration_seq"],
            })
        response = {"realm_id": realm_id, "bridges": bridges}
        directory_cache[realm_id] = (now + cfg.DIRECTORY_CACHE_TTL_SECONDS, response)
        return response

    @app.delete("/api/v1/bridges/{bridge_id}")
    def delete_bridge(bridge_id: str, request: Request,
                      authorization: str = Header(default=None)):
        guard(request, "delete", cfg.RATE_LIMIT_GENERAL)
        if not _auth_bearer(authorization, owner_token):
            raise HTTPException(status_code=401, detail="owner credential required")
        if not db.delete(bridge_id):
            raise HTTPException(status_code=404, detail="unknown bridge")
        invalidate_directory_cache()
        return {"ok": True}

    return app
