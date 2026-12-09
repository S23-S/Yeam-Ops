"""Containment safety and alert triage helpers."""
import respond
import soc
from db import KV


def test_never_blocks_loopback_or_own_machines(db, no_wazuh):
    assert respond.protected(db, "127.0.0.1")
    assert "own machines" in respond.protected(db, "10.0.0.5")          # an enrolled agent's IP
    assert respond.protected(db, "203.0.113.9") is None


def test_never_block_list_accepts_networks(db, no_wazuh):
    db.merge(KV(key="block_allowlist", value="127.0.0.1, 198.51.100.0/24"))
    db.commit()
    assert "never-block" in respond.protected(db, "198.51.100.77")


def test_automatic_blocking_limited_to_public_ips(db, no_wazuh):
    db.merge(KV(key="auto_block_private", value="0"))
    db.commit()
    ok, why = respond.can_auto_block(db, "10.20.30.40")
    assert not ok and "private" in why
    assert respond.can_auto_block(db, "8.8.8.8") == (True, None)     # 203.0.113.x is reserved, not public


def test_severity_bands_and_verdicts():
    assert [soc.band(x) for x in (3, 7, 9, 12)] == ["low", "medium", "high", "critical"]
    assert [soc.verdict(x) for x in (0, 30, 80)] == ["clean", "suspicious", "bad"]


def test_open_view_hides_acknowledged_and_suppressed():
    alerts = [{"id": "1", "state": None, "suppressed": None},
              {"id": "2", "state": {"status": "ack"}, "suppressed": None},
              {"id": "3", "state": None, "suppressed": 5}]
    assert [a["id"] for a in soc.filter_view(alerts, "open", False)] == ["1"]
    assert len(soc.filter_view(alerts, "all", True)) == 3
