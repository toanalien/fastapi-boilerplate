from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request

from .schemas import LoginRequest, TokenPair, RefreshRequest, MeResponse
from .services import JWTService, TokenStore
from . import config as cfg


def build_router(jwt_service: JWTService, token_store: TokenStore) -> APIRouter:
    router = APIRouter(tags=["auth"])

    @router.post("/login", response_model=TokenPair)
    def login(payload: LoginRequest):
        # Demo credential check. Replace with real user DB if available.
        if cfg.DEMO_USERNAME and cfg.DEMO_PASSWORD:
            if not (payload.username == cfg.DEMO_USERNAME and payload.password == cfg.DEMO_PASSWORD):
                raise HTTPException(status_code=401, detail="Invalid credentials")
        else:
            raise HTTPException(status_code=501, detail="Login not configured (set AUTH_DEMO_USERNAME/PASSWORD)")

        claims = {"role": "user"}
        at = jwt_service.create_access_token(subject=payload.username, custom_claims=claims)
        rt = jwt_service.create_refresh_token(subject=payload.username, custom_claims=claims)
        return TokenPair(access_token=at["token"], refresh_token=rt["token"], expires_in=cfg.ACCESS_TTL_SECONDS)

    @router.post("/refresh", response_model=TokenPair)
    def refresh(payload: RefreshRequest):
        try:
            claims = jwt_service.verify(payload.refresh_token, verify_exp=True)
        except Exception:
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
        jti = claims.get("jti")
        if not jti:
            raise HTTPException(status_code=403, detail="Refresh token missing jti")
        if token_store.is_refresh_used(jti):
            raise HTTPException(status_code=403, detail="Refresh token already used (replay detected)")
        # Mark old refresh token as used to prevent replay
        token_store.mark_refresh_used(jti)
        subject = claims.get("sub") or "unknown"
        custom = {k: v for k, v in claims.items() if k not in {"iss", "iat", "exp", "jti", "sub", "typ"}}
        at = jwt_service.create_access_token(subject=subject, custom_claims=custom)
        rt = jwt_service.create_refresh_token(subject=subject, custom_claims=custom)
        return TokenPair(access_token=at["token"], refresh_token=rt["token"], expires_in=cfg.ACCESS_TTL_SECONDS)

    @router.get("/me", response_model=MeResponse)
    def me(request: Request):
        # This endpoint relies on middleware to attach claims to request.state
        claims = getattr(request.state, "claims", {})
        sub = getattr(request.state, "subject", None)
        if not claims:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return MeResponse(sub=sub, claims=claims)

    # Demo protected route via middleware path prefixes
    @router.get("/protected/ping")
    def protected_ping(request: Request):
        claims = getattr(request.state, "claims", {})
        if not claims:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return {"ok": True, "sub": getattr(request.state, "subject", None)}

    @router.post("/revoke")
    def revoke_current_token(request: Request):
        claims = getattr(request.state, "claims", {})
        if not claims:
            raise HTTPException(status_code=401, detail="Unauthorized")
        jti = claims.get("jti")
        if not jti:
            raise HTTPException(status_code=400, detail="Token missing jti")
        token_store.revoke(jti)
        return {"revoked": True, "jti": jti}

    return router