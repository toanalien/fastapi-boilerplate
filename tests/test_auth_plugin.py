import os
import time
from fastapi.testclient import TestClient


def generate_test_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return priv_pem, pub_pem


def setup_auth_env():
    priv, pub = generate_test_keys()
    os.environ["AUTH_JWT_PRIVATE_KEY_PEM"] = priv
    os.environ["AUTH_JWT_PUBLIC_KEY_PEM"] = pub
    os.environ["AUTH_ISSUER"] = "no102-test"
    os.environ["AUTH_ACCESS_TTL_SECONDS"] = "2"
    os.environ["AUTH_REFRESH_TTL_SECONDS"] = "60"
    os.environ["AUTH_PROTECT_ALL"] = "false"
    os.environ["AUTH_PROTECTED_PATH_PREFIXES"] = "/plugins/auth/protected,/plugins/auth/revoke"
    os.environ["AUTH_EXCLUDE_PATHS"] = "/health,/plugins/auth/login,/plugins/auth/refresh"
    os.environ["AUTH_DEMO_USERNAME"] = "admin"
    os.environ["AUTH_DEMO_PASSWORD"] = "secret"
    os.environ["PLUGINS_ENABLED"] = "auth"


def load_auth_plugin():
    # Ensure app and plugin manager are initialized
    # Use SQLite for tests to avoid postgres driver dependency
    os.environ["DATABASE_URL"] = "sqlite:///:memory:"
    import app.main as main
    main.on_startup()
    assert main.plugin_manager is not None
    return main.app


def test_auth_login_and_protected_flow():
    setup_auth_env()
    app = load_auth_plugin()
    client = TestClient(app)

    # Login
    r = client.post("/plugins/auth/login", json={"username": "admin", "password": "secret"})
    assert r.status_code == 200
    data = r.json()
    assert "access_token" in data and "refresh_token" in data

    # Access protected route
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    p = client.get("/plugins/auth/protected/ping", headers=headers)
    assert p.status_code == 200

    # Missing token
    p2 = client.get("/plugins/auth/protected/ping")
    assert p2.status_code == 401


def test_refresh_rotation_and_replay_protection():
    setup_auth_env()
    app = load_auth_plugin()
    client = TestClient(app)

    r = client.post("/plugins/auth/login", json={"username": "admin", "password": "secret"})
    assert r.status_code == 200
    refresh_token = r.json()["refresh_token"]

    # First refresh succeeds
    first = client.post("/plugins/auth/refresh", json={"refresh_token": refresh_token})
    assert first.status_code == 200

    # Second refresh with same token should be blocked (replay)
    second = client.post("/plugins/auth/refresh", json={"refresh_token": refresh_token})
    assert second.status_code == 403


def test_expired_access_token_rejected():
    setup_auth_env()
    app = load_auth_plugin()
    client = TestClient(app)

    r = client.post("/plugins/auth/login", json={"username": "admin", "password": "secret"})
    token = r.json()["access_token"]
    time.sleep(3)  # allow token to expire (ttl=2)
    resp = client.get("/plugins/auth/protected/ping", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_invalid_token_rejected():
    setup_auth_env()
    app = load_auth_plugin()
    client = TestClient(app)

    resp = client.get("/plugins/auth/protected/ping", headers={"Authorization": "Bearer foo.bar.baz"})
    assert resp.status_code in (401, 403)


def test_revoke_current_token_blocks_access():
    setup_auth_env()
    # Ensure token does not expire during revoke flow
    os.environ["AUTH_ACCESS_TTL_SECONDS"] = "30"
    app = load_auth_plugin()
    client = TestClient(app)

    r = client.post("/plugins/auth/login", json={"username": "admin", "password": "secret"})
    token = r.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    # Revoke
    rv = client.post("/plugins/auth/revoke", headers=headers)
    assert rv.status_code == 200
    # Access protected after revoke -> forbidden
    p = client.get("/plugins/auth/protected/ping", headers=headers)
    assert p.status_code == 403


def test_middleware_performance_many_requests():
    setup_auth_env()
    app = load_auth_plugin()
    client = TestClient(app)

    r = client.post("/plugins/auth/login", json={"username": "admin", "password": "secret"})
    token = r.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Fire many sequential requests and ensure they pass
    for _ in range(300):
        p = client.get("/plugins/auth/protected/ping", headers=headers)
        assert p.status_code == 200