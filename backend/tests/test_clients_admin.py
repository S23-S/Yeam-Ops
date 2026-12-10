"""Admin client management: list, rename, delete (only when the client has no machines)."""
import pytest
from fastapi.testclient import TestClient

import ratelimit


@pytest.fixture()
def fake(users, no_wazuh, monkeypatch, db):
    import wazuh_client as w
    from db import User, UserClient

    groups = {"acme": [{"id": "001", "name": "pc-1"}], "empty-co": []}
    deleted = []
    monkeypatch.setattr(w, "list_clients", lambda: [{"name": n, "agents": 0} for n in ["default", *groups]])
    monkeypatch.setattr(w, "_raw_client_agents", lambda name: groups.get(name, []))
    monkeypatch.setattr(w, "_approved_ids", lambda name: {"001"} if name == "acme" else set())

    def delete(name):
        deleted.append(name)
        groups.pop(name, None)

    monkeypatch.setattr(w, "delete_client", delete)
    u = db.query(User).filter_by(username="t-client").first()
    if not db.get(UserClient, (u.id, "empty-co")):
        db.add(UserClient(user_id=u.id, client_name="empty-co"))
        db.commit()
    import main
    ratelimit._fails.clear()
    c = TestClient(main.app)
    tok = {r: c.post("/login", data={"username": f"t-{r}", "password": "correct horse battery"}).json()["access_token"]
           for r in ("admin", "analyst")}
    return c, {r: {"Authorization": "Bearer " + t} for r, t in tok.items()}, deleted


def test_list_clients(fake):
    c, h, _ = fake
    assert c.get("/admin/clients", headers=h["analyst"]).status_code == 403
    rows = {r["name"]: r for r in c.get("/admin/clients", headers=h["admin"]).json()}
    assert set(rows) == {"acme", "empty-co"}              # default group hidden
    assert rows["acme"]["machines"][0]["approved"] is True
    assert "t-client" in rows["empty-co"]["logins"]


def test_rename_client(fake):
    c, h, _ = fake
    r = c.patch("/admin/clients/empty-co", headers=h["admin"], json={"display_name": "  Empty   Co  "})
    assert r.status_code == 200 and r.json()["display"] == "Empty Co"


def test_delete_refuses_client_with_machines(fake):
    c, h, deleted = fake
    r = c.delete("/admin/clients/acme", headers=h["admin"])
    assert r.status_code == 409 and deleted == []


def test_delete_unknown_default_and_non_admin(fake):
    c, h, deleted = fake
    assert c.delete("/admin/clients/nope", headers=h["admin"]).status_code == 404
    assert c.delete("/admin/clients/default", headers=h["admin"]).status_code == 404
    assert c.delete("/admin/clients/empty-co", headers=h["analyst"]).status_code == 403
    assert deleted == []


def test_delete_empty_client_cleans_up(fake, db):
    from db import AuditLog, User, UserClient
    c, h, deleted = fake
    r = c.delete("/admin/clients/empty-co", headers=h["admin"])
    assert r.status_code == 200 and deleted == ["empty-co"]
    assert "t-client" in r.json()["logins_unlinked"]
    db.expire_all()
    assert db.query(UserClient).filter_by(client_name="empty-co").count() == 0
    assert db.query(User).filter_by(username="t-client").first() is not None   # account kept
    assert db.query(AuditLog).filter_by(action="client.delete", target="empty-co").count() >= 1


def test_open_cases_ignore_closed_statuses(fake, db):
    import time
    from db import Case
    c, h, _ = fake
    now = time.time()
    for st in ("new", "investigating", "resolved", "false_positive"):
        db.add(Case(client="empty-co", title="t", severity="low", status=st, created_by="t", created=now, updated=now))
    db.commit()
    rows = {r["name"]: r for r in c.get("/admin/clients", headers=h["admin"]).json()}
    assert rows["empty-co"]["open_cases"] == 2
