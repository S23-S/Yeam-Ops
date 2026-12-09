"""Shuffle write-back and Telegram decision buttons."""
import pytest
from fastapi.testclient import TestClient

import soar
import soc
from db import Case, CaseEvent, User

SECRET = {"X-Yeam-Secret": "s" * 40}


@pytest.fixture()
def api(users, no_wazuh):
    import main
    return TestClient(main.app)


def _case(db, severity="high", client="acme", ip="8.8.8.8", action=None):
    alerts = [{"id": "a1", "agent": "pc-1", "agent_id": "001", "level": 10, "src_ip": ip, "dst_ip": "10.0.0.1",
               "dns_query": "Bad-Domain.example.", "hashes": "SHA1=x,MD5=" + "a" * 32 + ",SHA256=" + "b" * 64,
               "src_user": "admin", "time": "2026-12-09T10:00:00+0000", "description": "t"}]
    c = soc.open_case(db, client, "Brute force test", severity, "detection", alerts, source_ip=ip, rule_key="brute_force")
    c.action_state = action
    db.commit()
    return c


def test_payload_carries_public_indicators_only(db, no_wazuh):
    p = soar.case_payload(db, _case(db))
    ind = p["indicators"]
    assert ind["ips"] == ["8.8.8.8"]                           # 10.0.0.1 is private: not sent out
    assert ind["domains"] == ["bad-domain.example"]
    assert "a" * 32 in ind["hashes"] and "b" * 64 in ind["hashes"]
    assert ind["hosts"] == ["pc-1"] and "admin" in ind["users"]


def test_case_update_needs_the_secret(api, db):
    c = _case(db)
    r = api.post("/respond/case-update", json={"case_id": c.id, "note": "x"}, headers={"X-Yeam-Secret": "wrong"})
    assert r.status_code == 401


def test_case_update_adds_note_and_only_raises_severity(api, db):
    c = _case(db, severity="high")
    r = api.post("/respond/case-update", headers=SECRET,
                 json={"case_id": c.id, "note": "VirusTotal: 12/70 engines", "verdict": "malicious", "severity": "critical"})
    assert r.status_code == 200 and r.json()["severity_raised"]
    db.expire_all()
    assert db.get(Case, c.id).severity == "critical"
    notes = [e.text for e in db.query(CaseEvent).filter_by(case_id=c.id, actor="shuffle")]
    assert any("Malicious" in t and "VirusTotal" in t for t in notes)
    # never lowers
    r = api.post("/respond/case-update", headers=SECRET, json={"case_id": c.id, "note": "clean", "severity": "low"})
    assert not r.json()["severity_raised"]
    db.expire_all()
    assert db.get(Case, c.id).severity == "critical"


def test_case_update_rejects_bad_input(api, db):
    c = _case(db)
    assert api.post("/respond/case-update", headers=SECRET,
                    json={"case_id": c.id, "note": "x", "severity": "extreme"}).status_code == 422
    assert api.post("/respond/case-update", headers=SECRET, json={"case_id": 999999, "note": "x"}).status_code == 404


def test_button_not_now_records_decision(db, users, no_wazuh):
    c = _case(db, action="recommended")
    ok, msg = soar.decide(db, users["analyst"], f"skip:{c.id}")
    db.expire_all()
    c = db.get(Case, c.id)
    assert ok and c.status == "investigating" and c.acked and c.action_state is None
    assert c.assignee == users["analyst"].username


def test_button_block_contains_case(db, users, no_wazuh, monkeypatch):
    import respond
    calls = []

    def fake_block(db_, case, actor, duration=None, ip=None):
        calls.append((actor, duration))
        case.action_state = "done"
        return True, "Blocked 8.8.8.8 on pc-1"
    monkeypatch.setattr(respond, "block", fake_block)
    c = _case(db, action="recommended")
    ok, _ = soar.decide(db, users["admin"], f"blk:{c.id}:86400")
    db.expire_all()
    assert ok and calls == [("t-admin", 86400)] and db.get(Case, c.id).status == "contained"
    ok, msg = soar.decide(db, users["admin"], f"blk:{c.id}:3600")      # second press does nothing
    assert not ok and len(calls) == 1


def test_button_respects_client_access_and_bad_data(db, users, no_wazuh):
    other = User(username="t-other", password_hash="x", role="analyst")
    db.add(other)
    db.commit()
    c = _case(db, action="recommended")
    assert soar.decide(db, other, f"skip:{c.id}") == (False, "Case not found.")
    assert soar.decide(db, users["admin"], "blk:1:999")[0] is False          # duration not offered
    assert soar.decide(db, users["admin"], "rm -rf")[0] is False


def test_button_from_unlinked_chat_is_refused(db, no_wazuh):
    sent = []
    soar.handle_button(db, {"id": "q1", "data": "skip:1", "message": {"chat": {"id": 424242, "type": "private"}}},
                       lambda m, **k: sent.append((m, k)))
    assert sent and sent[0][0] == "answerCallbackQuery" and sent[0][1].get("show_alert")


def test_playbook_sends_only_cases_with_indicators(db, no_wazuh, monkeypatch):
    import detect
    import shuffle_client
    sent = []
    monkeypatch.setenv("SHUFFLE_CASE_WEBHOOK", "http://shuffle.invalid/hook")
    monkeypatch.setattr(shuffle_client, "trigger", lambda env, payload: sent.append(payload))
    monkeypatch.setattr(detect, "apply_response", lambda *a, **k: None)   # containment is tested elsewhere
    detect.playbook(db, _case(db, ip="8.8.8.8"))
    detect.playbook(db, soc.open_case(db, "acme", "Private only", "high", "detection",
                                      [{"id": "p1", "agent": "pc-1", "src_ip": "10.1.1.1"}], source_ip="10.1.1.1",
                                      rule_key="brute_force"))
    assert len(sent) == 1 and sent[0]["indicators"]["ips"] == ["8.8.8.8"]
