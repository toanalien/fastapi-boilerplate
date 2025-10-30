from __future__ import annotations

import time
import uuid
from typing import Any, Dict, Optional

import jwt


class JWTService:
    def __init__(
        self,
        *,
        issuer: str,
        access_ttl_seconds: int,
        refresh_ttl_seconds: int,
        private_key_pem: str,
        public_key_pem: str,
    ) -> None:
        self.issuer = issuer
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_ttl_seconds = refresh_ttl_seconds
        self._priv = private_key_pem
        self._pub = public_key_pem

    def _now(self) -> int:
        return int(time.time())

    def _base_claims(self) -> Dict[str, Any]:
        now = self._now()
        return {"iss": self.issuer, "iat": now}

    def create_access_token(self, subject: str, custom_claims: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        jti = str(uuid.uuid4())
        now = self._now()
        payload: Dict[str, Any] = {
            **self._base_claims(),
            "sub": subject,
            "jti": jti,
            "exp": now + self.access_ttl_seconds,
            **(custom_claims or {}),
        }
        token = jwt.encode(payload, self._priv, algorithm="RS256")
        return {"token": token, "jti": jti, "exp": payload["exp"], "iat": payload["iat"]}

    def create_refresh_token(self, subject: str, custom_claims: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        jti = str(uuid.uuid4())
        now = self._now()
        payload: Dict[str, Any] = {
            **self._base_claims(),
            "sub": subject,
            "jti": jti,
            "typ": "refresh",
            "exp": now + self.refresh_ttl_seconds,
            **(custom_claims or {}),
        }
        token = jwt.encode(payload, self._priv, algorithm="RS256")
        return {"token": token, "jti": jti, "exp": payload["exp"], "iat": payload["iat"]}

    def verify(self, token: str, *, verify_exp: bool = True) -> Dict[str, Any]:
        options = {"verify_exp": verify_exp}
        return jwt.decode(token, self._pub, algorithms=["RS256"], options=options)


class TokenStore:
    """In-memory token store for revoked tokens and refresh rotation.

    For production, replace with persistent storage.
    """

    def __init__(self) -> None:
        self._revoked: set[str] = set()
        self._refresh_used: set[str] = set()

    def revoke(self, jti: str) -> None:
        self._revoked.add(jti)

    def is_revoked(self, jti: str) -> bool:
        return jti in self._revoked

    def mark_refresh_used(self, jti: str) -> None:
        self._refresh_used.add(jti)

    def is_refresh_used(self, jti: str) -> bool:
        return jti in self._refresh_used