DATABASE_URL=postgresql://user:password@postgres:5432/dbname
POSTGRES_USER=user
POSTGRES_PASSWORD=password
POSTGRES_DB=dbname
APP_NAME=FastAPI Docker App
DEBUG=true
PYTHONPATH=/app
PLUGINS_ENABLED=hello,analytics,items
AUTH_ISSUER=no102-app
AUTH_ACCESS_TTL_SECONDS=900
AUTH_REFRESH_TTL_SECONDS=1209600
AUTH_PROTECT_ALL=false
AUTH_PROTECTED_PATH_PREFIXES=/plugins/auth/protected
AUTH_EXCLUDE_PATHS=/health,/plugins/auth/login,/plugins/auth/refresh
# Provide RSA keys via file paths or PEM env vars; do NOT commit private key.
# Example (use in deployment):
# AUTH_JWT_PRIVATE_KEY_PATH=/run/secrets/jwt_private.pem
# AUTH_JWT_PUBLIC_KEY_PATH=/run/secrets/jwt_public.pem
# Or via PEM strings (not recommended for production):
# AUTH_JWT_PRIVATE_KEY_PEM="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
# AUTH_JWT_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
# Demo login (for plug-and-play without user DB)
AUTH_DEMO_USERNAME=admin
AUTH_DEMO_PASSWORD=change_me