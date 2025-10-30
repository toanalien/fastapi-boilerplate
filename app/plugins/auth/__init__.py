"""Auth plugin providing JWT-based authentication (RS256).

Features:
- RS256 JWT signing/verification with RSA keys loaded from env or files.
- Reusable middleware to protect routes and attach claims to request state.
- Endpoints: /auth/login, /auth/refresh, /auth/me, and protected demo route.
- Anti-replay via refresh token jti rotation and revoke support.
"""

__all__ = [
    "config",
    "services",
    "middleware",
    "routes",
    "schemas",
]