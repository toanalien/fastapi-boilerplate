from __future__ import annotations

from fastapi import APIRouter

from app.core.interfaces import ModuleInterface, ServiceRegistry, MiddlewareDef

from . import config as cfg
from .routes import build_router
from .services import JWTService, TokenStore
from .middleware import AuthMiddleware


def _load_key_from_env_or_file(pem: str | None, path: str | None) -> str:
    if pem:
        return pem
    if path:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    raise RuntimeError("RSA key not provided. Set AUTH_JWT_*_KEY_PATH or AUTH_JWT_*_KEY_PEM")


class Plugin(ModuleInterface):
    name = "auth"
    version = "1.0.0"

    def __init__(self) -> None:
        self.router: APIRouter | None = None
        self.jwt_service: JWTService | None = None
        self.token_store = TokenStore()

    def init(self, app, registry: ServiceRegistry) -> None:
        priv = _load_key_from_env_or_file(cfg.PRIVATE_KEY_PEM, cfg.PRIVATE_KEY_PATH)
        pub = _load_key_from_env_or_file(cfg.PUBLIC_KEY_PEM, cfg.PUBLIC_KEY_PATH)
        self.jwt_service = JWTService(
            issuer=cfg.ISSUER,
            access_ttl_seconds=cfg.ACCESS_TTL_SECONDS,
            refresh_ttl_seconds=cfg.REFRESH_TTL_SECONDS,
            private_key_pem=priv,
            public_key_pem=pub,
        )
        self.router = build_router(self.jwt_service, self.token_store)

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def get_router(self) -> APIRouter:
        return self.router  # type: ignore[return-value]

    def provides(self):
        return {
            "auth.jwt_service": self.jwt_service,
            "auth.token_store": self.token_store,
        }

    def middlewares(self):
        return [
            MiddlewareDef(
                cls=AuthMiddleware,
                kwargs={
                    "jwt_service": self.jwt_service,
                    "token_store": self.token_store,
                    "exclude_paths": cfg.EXCLUDE_PATHS,
                    "protected_path_prefixes": cfg.PROTECTED_PATH_PREFIXES,
                    "protect_all": cfg.PROTECT_ALL,
                },
            )
        ]