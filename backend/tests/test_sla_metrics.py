"""SLA states and the performance numbers built from them."""
import time
from types import SimpleNamespace

import metrics
import soc
from db import Case


def case(sev, age_min, acked_after=None, resolved_after=None, status="new"):
    now = time.time()
    created = now - age_min * 60
    return SimpleNamespace(severity=sev, created=created, status=status,
                           acked=created + acked_after * 60 if acked_after is not None else None,
                           resolved=created + resolved_after * 60 if resolved_after is not None else None)


def test_open_case_goes_ok_then_at_risk_then_breached():
    assert soc.sla_state(case("critical", 5))["state"] == "ok"           # 5 of 15 min used
    assert soc.sla_state(case("critical", 13))["state"] == "at_risk"     # past 80 %
    assert soc.sla_state(case("critical", 20))["state"] == "breached"


def test_acknowledged_case_is_measured_against_the_resolve_target():
    st = soc.sla_state(case("critical", 60, acked_after=5))
    assert st["ack"]["state"] == "met" and st["stage"] == "resolve" and st["state"] == "ok"


def test_closed_case_records_met_or_missed():
    late = soc.sla_state(case("high", 2000, acked_after=90, resolved_after=1500, status="resolved"))
    assert late["ack"]["state"] == "missed" and late["resolve"]["state"] == "missed"


def test_performance_counts_on_time_and_false_positives(db, users, no_wazuh):
    db.query(Case).delete()
    now = time.time()
    for i, (ack, status) in enumerate([(5, "resolved"), (30, "false_positive"), (10, "false_positive")]):
        db.add(Case(client="acme", title=f"t{i}", severity="critical", status=status, created_by="automation",
                    rule_key="fim_critical", created=now - 3600, updated=now, acked=now - 3600 + ack * 60,
                    resolved=now - 600))
    db.commit()
    m = metrics.performance(client="acme", days=7, user=users["admin"], db=db)
    crit = next(r for r in m["by_severity"] if r["severity"] == "critical")
    assert crit["cases"] == 3 and crit["ack_met_pct"] == 67           # 5 and 10 min on time, 30 min late
    rule = next(r for r in m["rules"] if r["rule"] == "fim_critical")
    assert rule["fp_pct"] == 67 and rule["tip"]
