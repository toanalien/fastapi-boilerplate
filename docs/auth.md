Auth Plugin (JWT RS256)
=======================

Provides JWT authentication using RS256 for the FastAPI app via the plugin system.

Features
- RS256 signing with RSA keys loaded from environment variables or secure file paths.
- Middleware validates `Authorization: Bearer <token>` headers and attaches claims to `request.state`.
- Handles valid, expired, and invalid tokens; returns appropriate HTTP errors (401, 403).
- Endpoints: `/plugins/auth/login`, `/plugins/auth/refresh`, `/plugins/auth/me`, `/plugins/auth/protected/ping`, `/plugins/auth/revoke`.
- Anti-replay protection: refresh tokens are single-use via `jti` tracking; revoke support.

Configuration (env)
- `AUTH_ISSUER` (default: `no102-app`)
- `AUTH_ACCESS_TTL_SECONDS` (default: `900`)
- `AUTH_REFRESH_TTL_SECONDS` (default: `1209600`)
- `AUTH_PROTECT_ALL` (default: `false`) – protect all routes except excludes.
- `AUTH_PROTECTED_PATH_PREFIXES` (default: `/plugins/auth/protected`)
- `AUTH_EXCLUDE_PATHS` (default: `/health,/plugins/auth/login,/plugins/auth/refresh`)
- `AUTH_JWT_PRIVATE_KEY_PATH` / `AUTH_JWT_PUBLIC_KEY_PATH` – recommended for production.
- `AUTH_JWT_PRIVATE_KEY_PEM` / `AUTH_JWT_PUBLIC_KEY_PEM` – for development only.
- `AUTH_DEMO_USERNAME` / `AUTH_DEMO_PASSWORD` – demo credentials.

Enable Plugin
- Add `auth` to `PLUGINS_ENABLED` or load/start via plugin manager endpoints.
- Ensure RSA keys are configured via env or mount secure file paths in Docker.

Usage
- Login:
  - `POST /plugins/auth/login` -> `{access_token, refresh_token}`
- Protected route:
  - Include `Authorization: Bearer <access_token>` and call `/plugins/auth/protected/ping`
- Refresh:
  - `POST /plugins/auth/refresh` with `{refresh_token}` -> new `{access_token, refresh_token}`; old refresh token becomes unusable.
- Revoke:
  - `POST /plugins/auth/revoke` with Authorization header to revoke current access token.

Notes
- Private keys must not be committed; use paths or secrets.
- For production revocation storage, replace the in-memory store with DB-backed persistence.