"""Threat intel, Sysmon rule, playbooks and entity investigation."""
import time

import pytest

import detect
import entity
import intel
import playbooks
import wazuh_client
from db import Case, CaseAlert, CaseEvent, IntelIoc, KV
from tests.test_detection import alert, cases


@pytest.fixture(autouse=True)
def clean(db, no_wazuh, users):
    for m in (CaseAlert, CaseEvent, Case, IntelIoc):
        db.query(m).delete()
    db.query(KV).filter(KV.key.like("pb:%")).delete(synchronize_session=False)
    now = time.time()
    db.add_all([IntelIoc(value="185.220.101.4", kind="ip", source="feodo", label="C2 · Emotet", first_seen=now, last_seen=now),
                IntelIoc(value="evil-c2.example", kind="domain", source="threatfox", label="botnet_cc · X", first_seen=now, last_seen=now),
                IntelIoc(value="a" * 64, kind="hash", source="threatfox", label="payload · Y", first_seen=now, last_seen=now)])
    db.commit()


def test_parse_sysmon_hashes():
    assert intel.parse_hashes("SHA1=" + "B" * 40 + ",MD5=" + "C" * 32 + ",SHA256=" + "A" * 64) == ["b" * 40, "c" * 32, "a" * 64]


def test_lookup_is_case_insensitive(db):
    assert intel.lookup(db, ["EVIL-C2.example", "8.8.8.8"]) == {
        "evil-c2.example": {"source": "abuse.ch ThreatFox", "label": "botnet_cc · X", "kind": "domain"}}


@pytest.mark.parametrize("field,value", [("src_ip", "185.220.101.4"), ("dst_ip", "185.220.101.4"),
                                         ("dns_query", "evil-c2.example"), ("hashes", "SHA256=" + "A" * 64)])
def test_threat_intel_match_opens_critical_case(db, field, value):
    detect.Engine(db).scan([alert(1, level=3, agent_id="001", agent="pc-1", **{field: value})])
    c = cases(db, "threat_intel")
    assert len(c) == 1 and c[0].severity == "critical"
    assert (c[0].source_ip == "185.220.101.4") == (field in ("src_ip", "dst_ip"))


def test_clean_indicators_open_nothing(db):
    detect.Engine(db).scan([alert(1, level=3, dst_ip="8.8.8.8", dns_query="example.org")])
    assert cases(db) == []


def test_sysmon_alert_opens_one_host_case_not_a_critical_alert_case(db):
    a = dict(level=12, groups=["sysmon", "sysmon_eid1_detections"], agent_id="001", agent="pc-1", rule_id="92057",
             description="Powershell with encoded command", process="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             parent="C:\Program Files\Microsoft Office\WINWORD.EXE", cmdline="powershell -enc SQBFAFgA")
    detect.Engine(db).scan([alert(1, **a), alert(2, **a)])
    assert len(cases(db, "suspicious_process")) == 1
    assert cases(db, "critical_alert") == []
    assert "WINWORD.EXE" in cases(db, "suspicious_process")[0].reason


def test_low_level_sysmon_noise_is_ignored(db):
    detect.Engine(db).scan([alert(1, level=4, groups=["sysmon", "sysmon_event1"])])
    assert cases(db) == []


def test_playbook_ticks_are_recorded_on_the_timeline(db, users):
    detect.Engine(db).scan([alert(1, level=3, src_ip="185.220.101.4")])
    c = cases(db, "threat_intel")[0]
    v = playbooks.get_playbook(c.id, users["analyst"], db)
    assert v["name"] == "Threat-intel match" and v["done"] == 0 and v["total"] == 5
    v = playbooks.tick(playbooks.Tick(done=True), c.id, "direction", users["analyst"], db)
    assert v["done"] == 1 and v["steps"][0]["by"] == "t-analyst"
    assert db.query(CaseEvent).filter_by(case_id=c.id, kind="playbook").count() == 1
    with pytest.raises(Exception):
        playbooks.tick(playbooks.Tick(done=True), c.id, "nonexistent", users["analyst"], db)


def test_entity_ip_view_combines_alerts_cases_and_intel(db, users, monkeypatch):
    detect.Engine(db).scan([alert(1, level=3, agent_id="001", agent="pc-1", src_ip="185.220.101.4")])
    seen = {}

    def fake_search(body):
        seen["body"] = body
        return {"hits": {"total": {"value": 1}, "hits": [{"_source": {"id": "1.1", "timestamp": "2026-12-09T10:00:00+0000",
                "agent": {"id": "001", "name": "pc-1"}, "rule": {"level": 10, "description": "sshd: brute force"},
                "data": {"srcip": "185.220.101.4"}}}]},
                "aggregations": {"max_level": {"value": 10}, "agents": {"buckets": [{"key": "pc-1", "doc_count": 1}]},
                                 "days": {"buckets": []}, "rules": {"buckets": []}}}
    monkeypatch.setattr(wazuh_client, "_search", fake_search)
    d = entity.entity("ip", "185.220.101.4", "acme", 7, users["analyst"], db)
    assert d["total"] == 1 and d["intel"]["source"] == "abuse.ch Feodo Tracker" and d["risk"] == "critical"
    assert d["agents"][0]["key"] == "pc-1" and len(d["cases"]) == 1
    assert {"terms": {"agent.id": ["001", "002"]}} in seen["body"]["query"]["bool"]["filter"]   # scoped to the client


def test_entity_hides_other_clients_machines(db, users):
    with pytest.raises(Exception):
        entity.entity("host", "not-my-machine", "acme", 7, users["analyst"], db)
    with pytest.raises(Exception):
        entity.entity("ip", "1.2.3.4", "other-client", 7, users["analyst"], db)
