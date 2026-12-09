"""End-to-end over HTTP: login, permissions, security headers."""
import pytest
from fastapi.testclient import TestClient

import ratelimit


@pytest.fixture()
def client(users, no_wazuh):
    import main
    ratelimit._fails.clear()
    return TestClient(main.app)


def login(c, user, pw="correct horse battery"):
    return c.post("/login", data={"username": user, "password": pw})


def test_health_and_csp(client):
    assert client.get("/health").json()["status"] == "ok"
    r = client.get("/app/")
    assert r.status_code == 200 and "default-src 'none'" in r.headers["content-security-policy"]


def test_everything_needs_login(client):
    for path in ("/clients", "/cases", "/automation", "/clients/acme/alerts", "/admin/users"):
        assert client.get(path).status_code == 401, path


def test_wrong_password_then_lockout(client):
    for _ in range(5):
        assert login(client, "t-analyst", "nope").status_code == 401
    assert login(client, "t-analyst", "nope").status_code == 429


def test_roles(client):
    tok = {r: login(client, f"t-{r}").json()["access_token"] for r in ("admin", "analyst", "client")}
    h = lambda r: {"Authorization": "Bearer " + tok[r]}
    assert client.get("/cases", headers=h("client")).status_code == 403          # clients: no SOC workflow
    assert client.get("/admin/users", headers=h("analyst")).status_code == 403   # analysts: no admin
    assert client.get("/clients/other/alerts", headers=h("analyst")).status_code == 404   # not their client
    assert client.get("/admin/users", headers=h("admin")).status_code == 200
