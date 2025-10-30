Auth Plugin (JWT RS256)
=======================

Overview
- Provides JWT-based authentication using RSA (RS256) for the FastAPI app via the plugin system.
- Mounts under `/plugins/auth/*` and adds a reusable middleware to protect routes and attach claims to `request.state`.
- Ships with demo login; replace with your own user validation as needed.

Features
- RS256 signing and verification using RSA keys loaded from environment or file paths.
- Middleware validates `Authorization: Bearer <token>` and attaches claims to `request.state`.
- Handles valid, expired, invalid, and revoked tokens with clear HTTP errors (`401`, `403`).
- Endpoints: `/plugins/auth/login`, `/plugins/auth/refresh`, `/plugins/auth/me`, `/plugins/auth/protected/ping`, `/plugins/auth/revoke`.
- Anti-replay protection: refresh tokens are single-use via `jti` tracking; access token revocation support.

Dependencies
- `PyJWT` and `cryptography` are required and listed in `requirements.txt`.

Configuration (Environment Variables)
- `AUTH_ISSUER` (default: `no102-app`)
- `AUTH_ACCESS_TTL_SECONDS` (default: `900`)
- `AUTH_REFRESH_TTL_SECONDS` (default: `1209600`)
- `AUTH_PROTECT_ALL` (default: `false`) – protect all routes except excludes.
- `AUTH_PROTECTED_PATH_PREFIXES` (default: `/plugins/auth/protected`) – comma-separated list of path prefixes to protect.
- `AUTH_EXCLUDE_PATHS` (default: `/health,/plugins/auth/login,/plugins/auth/refresh`) – comma-separated exact paths to exclude when `PROTECT_ALL=true`.
- `AUTH_JWT_PRIVATE_KEY_PATH` / `AUTH_JWT_PUBLIC_KEY_PATH` – recommended for production; read keys from secure files.
- `AUTH_JWT_PRIVATE_KEY_PEM` / `AUTH_JWT_PUBLIC_KEY_PEM` – for development only; provide PEM strings directly.
- `AUTH_DEMO_USERNAME` / `AUTH_DEMO_PASSWORD` – demo credentials for `/login` (replace in production).

Enable Plugin
- Add `auth` to `PLUGINS_ENABLED` or load/start via plugin manager endpoints.
- Ensure RSA keys are configured via environment or mounted file paths.

Endpoints
- `POST /plugins/auth/login` → `{ access_token, refresh_token, token_type, expires_in }`
- `POST /plugins/auth/refresh` → rotate refresh and issue new access/refresh; old refresh becomes unusable.
- `GET /plugins/auth/me` → returns `{ sub, claims }` populated by middleware.
- `GET /plugins/auth/protected/ping` → demo protected route.
- `POST /plugins/auth/revoke` → revoke current access token (requires Authorization header).

Usage Examples
- Login:
  - `curl -X POST http://localhost:8000/plugins/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"secret"}'`
- Protected route:
  - `curl http://localhost:8000/plugins/auth/protected/ping -H "Authorization: Bearer <access_token>"`
- Refresh:
  - `curl -X POST http://localhost:8000/plugins/auth/refresh -H 'Content-Type: application/json' -d '{"refresh_token":"<refresh>"}'`
- Revoke:
  - `curl -X POST http://localhost:8000/plugins/auth/revoke -H "Authorization: Bearer <access_token>"`
- Me:
  - `curl http://localhost:8000/plugins/auth/me -H "Authorization: Bearer <access_token>"`

Middleware Behavior
- Protected path detection:
  - If `AUTH_PROTECT_ALL=true`: protect all paths except `AUTH_EXCLUDE_PATHS`.
  - Otherwise: protect any request whose path starts with any of `AUTH_PROTECTED_PATH_PREFIXES`.
- Error codes:
  - `401` when missing/malformed header or token expired.
  - `403` when token invalid or revoked.
- Attaches `claims` and `subject` to `request.state` for downstream handlers.
- To protect additional routes (e.g., `/plugins/auth/revoke`), include their prefix in `AUTH_PROTECTED_PATH_PREFIXES`.

Token Model
- Access token:
  - Claims include `iss`, `iat`, `exp`, `sub`, `jti`, and custom claims (e.g., `role`).
  - `jti` uniquely identifies the token and is used for revocation.
- Refresh token:
  - Same base claims with `typ="refresh"`; longer TTL.
  - Single-use enforced via `jti` tracking in the token store.

Security Notes
- Do not commit private keys; use secure file paths or secrets management.
- Consider persistent storage (DB/Redis) for revocation and refresh replay tracking in production.
- Rotate keys periodically and handle key rollover for long-lived refresh tokens.
- Replace demo login with a real user store (DB) and password hashing.

Testing
- Run auth tests: `PYTHONPATH=. pytest -q tests/test_auth_plugin.py`
- Tests cover: login flow, protected routes, refresh rotation and replay protection, expired/invalid tokens, revoke behavior, and a simple performance loop.

Extensibility
- Replace `login` logic with your user validation and claims building.
- Add additional protected endpoints and adjust `AUTH_PROTECTED_PATH_PREFIXES` accordingly.
- Provide services to other modules via `Plugin.provides()` (e.g., JWT service, token store).