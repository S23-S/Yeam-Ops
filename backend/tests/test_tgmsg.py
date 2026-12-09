"""Telegram message layouts: escaping, content, plain-text fallback."""
from types import SimpleNamespace

import tgmsg


def case(**kw):
    base = dict(id=7, title="Brute force <b>x</b> & more", severity="high", client="acme", source_ip="203.0.113.9",
                reason="[Brute force] 12 failed logins for <root>", action_state="recommended",
                action_detail="Block 203.0.113.9", assignee=None, rule_key="bruteforce")
    base.update(kw)
    return SimpleNamespace(**base)


def test_new_case_escapes_and_shows_decision(db, monkeypatch):
    monkeypatch.setattr(tgmsg, "_hosts", lambda db_, c: "srv<1>")
    msg = tgmsg.new_case(db, case(), None)
    assert "<b>x</b>" not in msg and "&lt;b&gt;x&lt;/b&gt; &amp; more" in msg
    assert "&lt;root&gt;" in msg and "srv&lt;1&gt;" in msg
    assert "🟠 <b>HIGH</b>" in msg and "Your decision" in msg and "unassigned" in msg
    assert "[Brute force]" not in msg            # rule label prefix dropped from "Why"


def test_dashboard_link_only_for_https(monkeypatch):
    monkeypatch.setenv("YEAM_DASHBOARD_URL", "javascript:alert(1)")
    assert tgmsg.link("#cases") == ""
    monkeypatch.setenv("YEAM_DASHBOARD_URL", "https://soc.example:8443/")
    assert 'href="https://soc.example:8443/#cases"' in tgmsg.link("#cases")


def test_alert_and_platform_layouts():
    a = {"level": 12, "description": "<script>", "agent": "web-1", "rule_id": "5712", "src_ip": "198.51.100.4"}
    msg = tgmsg.alert(a, {"acme"}, 3)
    assert msg.startswith("🔴") and "&lt;script&gt;" in msg and "×3" in msg and "198.51.100.4" in msg
    out = tgmsg.platform([("Wazuh API", "timeout <5s>")], [("Indexer", "ok")])
    assert len(out) == 2 and "timeout &lt;5s&gt;" in out[0] and "recovered" in out[1]


def test_say_falls_back_to_plain_text(monkeypatch):
    import notifier
    sent = []

    def fake_tg(method, **p):
        sent.append(p)
        return None if p.get("parse_mode") else {"ok": True}
    monkeypatch.setattr(notifier, "tg", fake_tg)
    assert notifier.say(1, "<b>Hi</b> &amp; bye")
    assert sent[0]["parse_mode"] == "HTML" and sent[1]["text"] == "Hi & bye" and "parse_mode" not in sent[1]
