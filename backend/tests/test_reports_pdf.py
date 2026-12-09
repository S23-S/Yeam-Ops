"""PDF reports: rendering, who receives what, schedule, access control."""
import datetime as dt
import importlib.util

import pytest
from fastapi.testclient import TestClient

import report_delivery
import report_pdf

HAS_WEASY = importlib.util.find_spec("weasyprint") is not None


def fake_report(client="acme", audience="admin", title="Brute force"):
    return {
        "client": client, "display": client.upper(), "days": 7, "audience": audience,
        "period": {"from": 1_796_000_000, "to": 1_796_600_000}, "generated": 1_796_600_000, "generated_by": "x",
        "summary": {"alerts": 1450, "high_critical": 38, "by_severity": {"critical": 2, "high": 36, "medium": 0, "low": 0},
                    "cases_opened": 3, "cases_closed": 2, "cases_open_now": 1, "mtta_seconds": 780, "mttr_seconds": 5000,
                    "blocked_ips": 2, "blocks": 2, "failed_logins": 96, "machines": 2, "online": 2, "posture": 61,
                    "vulns": {"Critical": 65, "High": 750}, "fim_changes": {"modified": 3}},
        "daily": [{"t": 1_796_000_000_000 + i * 86_400_000, "total": 10 * i, "high": i} for i in range(7)],
        "incidents": [{"ref": "CASE-0001", "title": title, "severity": "high", "status": "contained",
                       "created": 1_796_100_000, "resolved": None, "auto": True, "action": "Blocked 8.8.8.8"}],
        "attackers": [{"ip": "8.8.8.8", "country": "US", "rep": {"score": 90}, "alerts": 40, "failed": 40}],
        "accounts": [{"user": "<b>root</b>", "failed": 30, "success": 0}],
        "mitre": [{"name": "Credential Access", "techniques": [{"id": "T1110", "name": "Brute Force", "count": 40}]}],
        "top_vulns": [{"package": "linux-image", "agent": "srv-1", "critical": 3, "high": 5, "fix": "6.8.0-150"}],
        "machines": [{"name": "srv-1", "status": "active", "os": "Ubuntu", "posture": 61, "alerts": 900}],
        "fim_recent": [{"time": "2026-12-09T10:00:00Z", "agent": "srv-1", "path": "/etc/cron.d/x", "event": "added"}],
        "recommendations": [{"level": "critical", "text": "Patch 65 critical vulnerabilities."}],
    }


def test_render_escapes_log_values_and_marks_audience():
    html = report_pdf.render_client(fake_report(title="<script>alert(1)</script>"))
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "&lt;b&gt;root&lt;/b&gt;" in html
    assert "SOC internal copy" in html
    client_html = report_pdf.render_client(fake_report(audience="client"))
    assert "SOC internal copy" not in client_html and "only your organisation" in client_html


def test_overview_lists_every_client_worst_first():
    calm = fake_report("calm")
    calm["summary"].update(high_critical=0, cases_open_now=0, by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0},
                           vulns={"Critical": 0})
    html = report_pdf.render_overview([calm, fake_report("busy")], 7)
    assert html.index("BUSY") < html.index("CALM") and "do not forward" in html


@pytest.mark.skipif(not HAS_WEASY, reason="weasyprint not installed")
def test_pdf_bytes():
    pdf = report_pdf.to_pdf(report_pdf.render_client(fake_report()))
    assert pdf[:4] == b"%PDF" and len(pdf) > 5000


def test_clients_for_each_role(db, users, no_wazuh, monkeypatch):
    import wazuh_client as w
    monkeypatch.setattr(w, "list_clients", lambda: [{"name": "acme", "agents": 2}, {"name": "other", "agents": 1},
                                                    {"name": "empty", "agents": 0}, {"name": "default", "agents": 3}])
    assert report_delivery.clients_for(users["admin"]) == ["acme", "other"]      # no empty / default
    assert report_delivery.clients_for(users["analyst"]) == ["acme"]
    assert report_delivery.clients_for(users["client"]) == ["acme"]


def test_schedule_sends_once_on_monday(db, monkeypatch):
    from db import KV
    db.query(KV).filter(KV.key.like("rep:%")).delete(synchronize_session=False)
    db.commit()
    sent = []
    monkeypatch.setattr(report_delivery, "send_all", lambda db_, period, only_user=None: sent.append(period) or 1)
    monday_9 = dt.datetime(2026, 12, 7, 9, 0)            # a Monday
    monkeypatch.setattr(report_delivery, "_local_now", lambda: monday_9)
    report_delivery.scheduled(db)
    report_delivery.scheduled(db)                         # second call in the same week: nothing
    assert sent == ["weekly"]
    monkeypatch.setattr(report_delivery, "_local_now", lambda: dt.datetime(2026, 12, 8, 7, 0))
    report_delivery.scheduled(db)
    assert sent == ["weekly"]                              # Tuesday: nothing
    monkeypatch.setattr(report_delivery, "_local_now", lambda: dt.datetime(2027, 1, 1, 8, 30))
    report_delivery.scheduled(db)
    assert sent == ["weekly", "monthly"]                   # 1st of the month


def test_pdf_download_respects_client_access(users, no_wazuh, monkeypatch):
    import auth
    import main
    monkeypatch.setattr(report_delivery, "build", lambda db, client, days, user: fake_report(client, user.role))
    monkeypatch.setattr(report_pdf, "to_pdf", lambda html: b"%PDF-fake")
    c = TestClient(main.app)
    tok = auth.create_token("t-client")
    h = {"Authorization": "Bearer " + tok}
    assert c.get("/clients/acme/report.pdf", headers=h).content == b"%PDF-fake"
    assert c.get("/clients/other/report.pdf", headers=h).status_code in (403, 404)
    assert c.put("/automation/reports", json={"weekly": False}, headers=h).status_code == 403


def test_report_command_needs_linked_chat(db, monkeypatch):
    import notifier
    said = []
    monkeypatch.setattr(notifier, "tg", lambda m, **k: said.append(k.get("text")))
    notifier.handle_report(db, 999_111, "/report")
    assert said and "Link your Yeam account" in said[0]
