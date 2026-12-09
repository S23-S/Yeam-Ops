"""Detection engine: rules fire on the right things, stay quiet on noise, group into incidents."""
import time

import pytest

import detect
from db import Case, CaseAlert, KV

BS = "\\"


def alert(i, **kw):
    a = {"id": f"9{int(time.time()*1000)%10**8}{i}.{i}", "time": "2026-12-09T10:00:00+0000", "agent_id": "002",
         "agent": "srv-1", "level": 5, "rule_id": "1000", "description": "x", "groups": [], "mitre": [], "log": ""}
    a.update(kw)
    return a


def cases(db, rule=None):
    q = db.query(Case).filter(Case.client == "acme")
    return q.filter(Case.rule_key == rule).all() if rule else q.all()


@pytest.fixture(autouse=True)
def clean(db, no_wazuh, users):
    for m in (CaseAlert, Case):
        db.query(m).delete()
    db.query(KV).filter(KV.key.like("maint:%") | KV.key.like("expected_restart:%")).delete(synchronize_session=False)
    db.commit()


# ---- path matching used by the critical-file rule ----
@pytest.mark.parametrize("path,pattern,expected", [
    ("/etc/cron.d/evil", "/etc/cron.d", True),
    ("/etc/cron.daily/x", "/etc/cron.d", False),                    # prefix of a name, not a folder
    (BS.join(["c:", "windows", "system32", "tasks", "microsoftedgeupdatetaskcore"]),
     BS.join(["c:", "windows", "system32", "tasks", "microsoftedgeupdate*"]), True),
    (BS.join(["c:", "windows", "system32", "tasks", "evil"]),
     BS.join(["c:", "windows", "system32", "tasks", "microsoftedgeupdate*"]), False),
    ("/etc/passwd", "/etc/passwd", True),
])
def test_under(path, pattern, expected):
    assert detect._under(path, pattern) is expected


# ---- rules ----
def test_critical_alert_opens_one_case_and_groups_repeats(db):
    e = detect.Engine(db)
    e.scan([alert(1, level=13, rule_id="5104", description="promiscuous mode"),
            alert(2, level=13, rule_id="5104", description="promiscuous mode")])
    assert len(cases(db, "critical_alert")) == 1
    detect.Engine(db).scan([alert(3, level=13, rule_id="5104", description="promiscuous mode")])
    c = cases(db, "critical_alert")
    assert len(c) == 1 and db.query(CaseAlert).filter_by(case_id=c[0].id).count() == 3


def test_vulnerability_and_posture_alerts_never_open_critical_cases(db):
    detect.Engine(db).scan([alert(1, level=13, groups=["vulnerability-detector"]), alert(2, level=13, groups=["sca"])])
    assert cases(db) == []


def test_routine_account_change_is_not_a_privilege_change(db):
    detect.Engine(db).scan([alert(1, level=8, description="User account changed", mitre=["T1098"])])
    assert cases(db, "privilege_change") == []


def test_new_user_is_a_privilege_change(db):
    detect.Engine(db).scan([alert(1, level=8, description="New user added to the system.", groups=["adduser"])])
    assert len(cases(db, "privilege_change")) == 1


def test_security_tool_disabled(db):
    detect.Engine(db).scan([alert(1, level=10, description="Defender real-time protection disabled", mitre=["T1562.001"])])
    assert len(cases(db, "defense_evasion")) == 1


def test_planned_agent_restart_is_not_tampering(db):
    db.add(KV(key="expected_restart:002", value=str(time.time() + 600)))
    db.commit()
    detect.Engine(db).scan([alert(1, level=3, description="Wazuh agent stopped.", mitre=["T1562.001"])])
    assert cases(db) == []


# ---- critical files ----
def test_softlanding_tasks_are_ignored_entirely(db):
    p = BS.join(["c:", "windows", "system32", "tasks", "softlanding", "s-1-5-21-1", "task-{abc}"])
    detect.Engine(db).scan([alert(1, agent_id="001", fim_path=p, fim_event="added"),
                            alert(2, agent_id="001", fim_path=p, fim_event="deleted")])
    assert cases(db) == []


def test_updater_modifying_its_task_is_ignored_but_a_new_task_is_not(db):
    t = BS.join(["c:", "windows", "system32", "tasks"])
    detect.Engine(db).scan([alert(1, agent_id="001", fim_path=t + BS + "microsoftedgeupdatetaskmachinecore", fim_event="modified")])
    assert cases(db) == []
    detect.Engine(db).scan([alert(2, agent_id="001", fim_path=t + BS + "updater-backdoor", fim_event="added")])
    assert len(cases(db, "fim_critical")) == 1


def test_many_file_changes_on_one_machine_form_one_incident(db):
    detect.Engine(db).scan([alert(i, fim_path=p, fim_event="modified")
                            for i, p in enumerate(["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/ssh/sshd_config"])])
    detect.Engine(db).scan([alert(9, level=8, description="New user added to the system.", groups=["adduser"])])
    assert len(cases(db)) == 1, [c.title for c in cases(db)]


def test_maintenance_window_pauses_host_rules(db):
    db.add(KV(key="maint:002", value=f"{time.time() + 3600}|tester|patching"))
    db.commit()
    detect.Engine(db).scan([alert(1, fim_path="/etc/passwd", fim_event="modified"),
                            alert(2, level=8, description="New user added to the system.", groups=["adduser"])])
    assert cases(db) == []


def test_dismissed_pattern_stays_closed_for_24h(db):
    import soc
    detect.Engine(db).scan([alert(1, level=13, rule_id="5104", description="promiscuous mode")])
    c = cases(db)[0]
    soc.patch_case(soc.CasePatch(status="false_positive"), cid=c.id, user=db.query(__import__("db").User).filter_by(role="admin").first(), db=db)
    detect.Engine(db).scan([alert(2, level=13, rule_id="5104", description="promiscuous mode")])
    assert len(cases(db)) == 1
