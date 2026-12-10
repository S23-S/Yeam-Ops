"""All-clients overview: role isolation, worst-first sorting, per-machine dedupe, closed cases ignored."""
import time

import pytest
from fastapi.testclient import TestClient

import ratelimit


@pytest.fixture()
def fl(users, no_wazuh, monkeypatch, db):
    import fleet
    import wazuh_client as w
    from db import Case

    groups = {
        "acme": [{"id": "001", "name": "pc-1", "status": "active"}, {"id": "002", "name": "srv-1", "status": "active"}],
        "quiet": [{"id": "002", "name": "srv-1", "status": "active"}, {"id": "003", "name": "old", "status": "disconnected"}],
        "calm": [],
    }
    monkeypatch.setattr(w, "list_clients", lambda: [{"name": n} for n in ["default", *groups]])
    monkeypatch.setattr(w, "client_agents", lambda n: groups.get(n, []))
    sev = {"001": {"critical": 2, "high": 1, "medium": 0, "low": 5}, "002": {"critical": 0, "high": 0, "medium": 1, "low": 1},
           "003": {"critical": 0, "high": 0, "medium": 0, "low": 0}}
    seen_ids = []

    def stats(ids, hours):
        seen_ids.append(list(ids))
        return {i: dict(sev[i]) for i in ids}, [{"t": 0, "n": 3}], [{"id": "5710", "count": 9, "description": "x", "level": 5}]

    monkeypatch.setattr(fleet, "alert_stats", stats)
    db.query(Case).filter(Case.client.in_(["acme", "quiet", "calm"])).delete()
    now = time.time()
    for client, st in (("quiet", "new"), ("quiet", "resolved"), ("quiet", "false_positive")):
        db.add(Case(client=client, title="t", severity="medium", status=st, created_by="t", created=now, updated=now))
    db.commit()
    import main
    ratelimit._fails.clear()
    c = TestClient(main.app)
    tok = {r: c.post("/login", data={"username": f"t-{r}", "password": "correct horse battery"}).json()["access_token"]
           for r in ("admin", "analyst", "client")}
    return c, {r: {"Authorization": "Bearer " + t} for r, t in tok.items()}, seen_ids


def test_client_role_cannot_see_fleet(fl):
    c, h, _ = fl
    assert c.get("/fleet", headers=h["client"]).status_code == 403
    assert c.get("/fleet").status_code == 401


def test_analyst_only_sees_assigned_clients(fl):
    c, h, seen = fl
    d = c.get("/fleet", headers=h["analyst"]).json()
    assert [x["name"] for x in d["clients"]] == ["acme"]       # t-analyst is assigned to acme only
    assert sorted(seen[-1]) == ["001", "002"]                  # no other client's machines are queried


def test_admin_sees_all_worst_first_and_totals_dedupe(fl):
    c, h, _ = fl
    d = c.get("/fleet", headers=h["admin"]).json()
    names = [x["name"] for x in d["clients"]]
    assert names == ["acme", "quiet", "calm"]                  # critical alerts > open case/offline > healthy
    rows = {x["name"]: x for x in d["clients"]}
    assert rows["acme"]["status"] == "action" and rows["quiet"]["status"] == "watch" and rows["calm"]["status"] == "ok"
    assert rows["quiet"]["open_cases"] == 1 and rows["quiet"]["new_cases"] == 1    # closed cases ignored
    assert rows["quiet"]["machines"] == {"total": 2, "online": 1, "offline": 1}
    t = d["totals"]
    assert t["machines"] == 3 and t["online"] == 2                                  # srv-1 counted once
    assert t["alerts"]["low"] == 6 and t["alerts"]["critical"] == 2                 # not double-counted
    assert t["needs_action"] == 1 and d["top_rules"][0]["id"] == "5710"
    assert "default" not in names


def test_hours_is_bounded(fl):
    c, h, _ = fl
    assert c.get("/fleet?hours=500", headers=h["admin"]).status_code == 422
