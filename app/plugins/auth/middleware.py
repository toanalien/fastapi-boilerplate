from __future__ import annotations

from typing import Iterable, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .services import JWTService, TokenStore


class AuthMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        *,
        jwt_service: JWTService,
        token_store: TokenStore,
        exclude_paths: Iterable[str] = (),
        protected_path_prefixes: Iterable[str] = (),
        protect_all: bool = False,
    ) -> None:
        super().__init__(app)
        self.jwt = jwt_service
        self.store = token_store
        self.exclude_paths = set(exclude_paths)
        self.protected_path_prefixes = list(protected_path_prefixes)
        self.protect_all = protect_all

    def _is_excluded(self, path: str) -> bool:
        return path in self.exclude_paths

    def _is_protected(self, path: str) -> bool:
        if self.protect_all:
            return not self._is_excluded(path)
        return any(path.startswith(pfx) for pfx in self.protected_path_prefixes)

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if not self._is_protected(path):
            return await call_next(request)

        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return JSONResponse({"detail": "Authorization header missing or malformed"}, status_code=401)

        token = auth_header.split(" ", 1)[1].strip()
        try:
            claims = self.jwt.verify(token, verify_exp=True)
            if self.store.is_revoked(claims.get("jti", "")):
                return JSONResponse({"detail": "Token revoked"}, status_code=403)
        except Exception as exc:
            msg = str(exc)
            if "expired" in msg.lower():
                return JSONResponse({"detail": "Token expired"}, status_code=401)
            return JSONResponse({"detail": "Invalid token"}, status_code=403)

        # Attach claims to request state for downstream handlers
        request.state.claims = claims
        request.state.subject = claims.get("sub")
        return await call_next(request)