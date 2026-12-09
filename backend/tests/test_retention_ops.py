"""Retention policy shape and validation; watchdog off-machine check."""
import pytest
from fastapi import HTTPException

import retention


def test_policy_deletes_after_the_chosen_age_and_covers_new_indices():
    p = retention._policy(90, "wazuh-alerts-*", "x")["policy"]
    hot, delete = p["states"]
    assert hot["transitions"][0]["conditions"]["min_index_age"] == "90d"
    assert delete["actions"] == [{"delete": {}}]
    assert p["ism_template"][0]["index_patterns"] == ["wazuh-alerts-*"]


def test_only_offered_periods_and_logs_at_least_as_long(db, users, monkeypatch):
    monkeypatch.setattr(retention, "apply", lambda db: {})
    admin = users["admin"]
    with pytest.raises(HTTPException):
        retention.put_retention(retention.Retention(alerts_days=45, logs_days=365), actor=admin, db=db)
    with pytest.raises(HTTPException):
        retention.put_retention(retention.Retention(alerts_days=365, logs_days=90), actor=admin, db=db)
    monkeypatch.setattr(retention, "status", lambda: {"policies": [], "alert_indices": 0, "managed": 0})
    out = retention.put_retention(retention.Retention(alerts_days=180, logs_days=365), actor=admin, db=db)
    assert out["alerts_days"] == 180 and out["logs_days"] == 365
