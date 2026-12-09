"""Test setup: a throwaway database and fake settings, so tests never touch real data or Wazuh."""
import os
import pathlib
import sys
import tempfile

_tmp = tempfile.mkdtemp(prefix="yeam-test-")
os.environ.update({
    "YEAM_DB": os.path.join(_tmp, "test.db"),
    "JWT_SECRET": "test-secret-" + "x" * 40,
    "YEAM_DATA_KEY": "q6wWJ8Yq0pX3p2cVgE7hT5cM1jQwZb9nS4rL8uDkF0A=",
    "WAZUH_API_USER": "u", "WAZUH_API_PASSWORD": "p", "INDEXER_USER": "u", "INDEXER_PASSWORD": "p",
    "WAZUH_API_URL": "https://wazuh.invalid:55000", "WAZUH_INDEXER_URL": "https://wazuh.invalid:9200",
    "SHUFFLE_CALLBACK_SECRET": "s" * 40, "TELEGRAM_BOT_TOKEN": "",
})
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402


@pytest.fixture()
def db():
    from db import SessionLocal, init_db
    init_db()
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture()
def users(db):
    """One user per role, created fresh for each test run that needs them."""
    import auth
    from db import User, UserClient
    out = {}
    for name, role in (("t-admin", "admin"), ("t-analyst", "analyst"), ("t-client", "client")):
        u = db.query(User).filter_by(username=name).first()
        if u is None:
            u = User(username=name, password_hash=auth.hash_password("correct horse battery"), role=role)
            db.add(u)
            db.commit()
            if role != "admin":
                db.add(UserClient(user_id=u.id, client_name="acme"))
                db.commit()
        out[role] = u
    return out


@pytest.fixture()
def no_wazuh(monkeypatch):
    """Replace every Wazuh network call with predictable fakes."""
    import wazuh_client as w
    agents = [{"id": "001", "name": "pc-1", "status": "active", "ip": "10.0.0.5", "os": {"platform": "windows"}},
              {"id": "002", "name": "srv-1", "status": "active", "ip": "10.0.0.6", "os": {"platform": "ubuntu"}}]
    monkeypatch.setattr(w, "client_agents", lambda name: agents if name == "acme" else [])
    monkeypatch.setattr(w, "list_agents", lambda: agents)
    monkeypatch.setattr(w, "approved_groups", lambda: {"001": {"acme"}, "002": {"acme"}})
    monkeypatch.setattr(w, "alerts_by_ids", lambda ids, agent_ids: [
        {"id": i, "time": "2026-12-09T10:00:00+0000", "agent_id": "001", "agent": "pc-1", "level": 10,
         "rule_id": "5710", "description": "test", "src_ip": "203.0.113.9"} for i in ids])
    monkeypatch.setattr(w, "alerts_from_ip", lambda ip, ids, hours=24, n=50: [])
    monkeypatch.setattr(w, "recent_source_ips", lambda hours=2: {})
    monkeypatch.setattr(w, "list_clients", lambda: [{"name": "acme", "agents": 2}])
    return agents
