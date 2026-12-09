"""Detection engine: turns Wazuh alerts into SOC cases automatically.

Runs inside the yeam-enrich service (see enricher.py). Each cycle it reads alerts newer than a
saved cursor, evaluates the enabled rules, and either opens a case or adds the alerts to the
open case for the same pattern (group key), so one attack = one case, not hundreds.
New cases get the playbook: auto-assign, Telegram, optional Shuffle webhook.
"""
import datetime as dt
import json
import os
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import auth
import soc
import wazuh_client as wazuh
from db import KV, AutomationRule, Case, IpReputation, TelegramLink, User, get_db

ACTOR = "automation"

# ---------- rule catalogue (defaults; admins change them on the Automation tab) ----------
RULES = {
    "critical_alert": {
        "label": "Critical alert", "severity": "critical",
        "about": "Any single alert at or above the level (vulnerability and posture scans excluded).",
        "params": {"min_level": 12, "response": "recommend"},
    },
    "brute_force": {
        "label": "Brute force", "severity": "high",
        "about": "Many failed logins from one source IP within a short window (MITRE T1110).",
        "params": {"failures": 10, "window_minutes": 5, "response": "auto"},
    },
    "brute_success": {
        "label": "Login after failures", "severity": "critical",
        "about": "A successful login from an IP that just failed several times: possible compromised account.",
        "params": {"failures": 3, "window_minutes": 30, "response": "recommend"},
    },
    "defense_evasion": {
        "label": "Security tool disabled", "severity": "high",
        "about": "Antivirus / Defender / audit tooling disabled or tampered with (MITRE T1562).",
        "params": {"response": "none"},
    },
    "privilege_change": {
        "label": "Privilege change", "severity": "high",
        "about": "New user created, or a user added to Administrators / sudo / wheel (MITRE T1098, T1136).",
        "params": {"min_level": 5, "response": "none"},
    },
    "known_bad_ip": {
        "label": "Known malicious IP", "severity": "high",
        "about": "AbuseIPDB confidence at or above the score for a source IP in your alerts. 90+ is raised to critical.",
        "params": {"min_score": 75, "response": "auto"},
    },
    "fim_critical": {
        "label": "Critical file changed", "severity": "high",
        "about": "A sensitive file or folder changed: accounts, sudo, SSH keys, cron, services, hosts, scheduled tasks, startup (MITRE T1053, T1543, T1098).",
        "params": {"paths": "/etc/passwd, /etc/shadow, /etc/group, /etc/sudoers, /etc/sudoers.d, /etc/ssh, /root/.ssh, "
                            "/etc/cron.d, /etc/crontab, /var/spool/cron, /etc/systemd/system, "
                            "C:\\Windows\\System32\\drivers\\etc\\hosts, C:\\Windows\\System32\\Tasks, "
                            "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                   "ignore_paths": "C:\\Windows\\System32\\Tasks\\SoftLanding",
                   "ignore_modified": "C:\\Windows\\System32\\Tasks\\Microsoft, C:\\Windows\\System32\\Tasks\\MicrosoftEdgeUpdate*, "
                                      "C:\\Windows\\System32\\Tasks\\GoogleUpdate*, C:\\Windows\\System32\\Tasks\\OneDrive*",
                   "response": "none"},
    },
    "threat_intel": {
        "label": "Threat-intel match", "severity": "critical",
        "about": "An IP, domain or file hash seen on your machines is on a threat-intel feed (botnet C2, malware infrastructure, compromised hosts).",
        "params": {"response": "recommend"},
    },
    "suspicious_process": {
        "label": "Suspicious process (Sysmon)", "severity": "high",
        "about": "Wazuh's Sysmon rules flagged process behaviour: encoded PowerShell, Office spawning shells, credential dumping, LOLBins (MITRE T1059, T1003, T1218).",
        "params": {"min_level": 10, "response": "none"},
    },
    "agent_offline": {
        "label": "Machine offline", "severity": "medium",
        "about": "An approved machine stopped reporting. It may be down, or someone stopped the agent.",
        "params": {"minutes": 10, "response": "none"},
    },
}
SEVERITIES = soc.SEVERITIES
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
RESPONSES = ("auto", "recommend", "none")
HOST_RULES = ("fim_critical", "privilege_change", "defense_evasion", "suspicious_process")   # changes on a machine, not an attacker IP
FAILED = {"authentication_failed", "authentication_failures", "win_authentication_failed", "invalid_login"}
SUCCESS = {"authentication_success"}
PRIV_GROUPS = {"adduser", "addgroup", "group_changed", "win_group_changed", "group_created", "account_created"}
PRIV_EVENTS = {"4720", "4728", "4732", "4756"}   # user created; added to global/local/universal group
PRIV_TEXT = re.compile(r"sudoers|added to (the )?(group|administrators)|administrators group|"
                       r"new user added|new group added|user account (was )?created|member was added", re.I)
EVASION_TEXT = re.compile(r"(defender|antivirus|anti-virus|real-?time protection|tamper protection|firewall|"
                          r"audit (log|policy)).{0,40}(disabled|turned off|stopped|cleared)|log (was )?cleared", re.I)
SKIP_GROUPS = {"sca", "vulnerability-detector", "yeam_intel"}   # yeam_intel hits become "Threat-intel match" cases
FIELDS = wazuh.ALERT_FIELDS + ["@timestamp", "syscheck.path", "syscheck.event"]   # ALERT_FIELDS includes Sysmon fields


# ---------- settings ----------
def kv_get(db, key, default=None):
    row = db.get(KV, key)
    return row.value if row else default


def kv_set(db, key, value):
    row = db.get(KV, key)
    if row:
        row.value = value
    else:
        db.add(KV(key=key, value=value))
    db.commit()


def settings(db):
    """{key: {"enabled", "severity", "params"}} with defaults filled in."""
    rows = {r.key: r for r in db.query(AutomationRule)}
    out = {}
    for k, d in RULES.items():
        r = rows.get(k)
        params = dict(d["params"])
        if r is not None:
            try:
                params.update({p: v for p, v in json.loads(r.params or "{}").items() if p in params})
            except ValueError:
                pass
        out[k] = {"enabled": r.enabled if r is not None else True,
                  "severity": r.severity if r is not None else d["severity"], "params": params}
    return out


# ---------- alert helpers ----------
def _fetch_since(cursor, n=500):
    body = {
        "size": n,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "_source": FIELDS,
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gt": cursor}}}]}},
    }
    hits = wazuh._search(body)["hits"]["hits"]
    out = []
    for h in hits:
        s = h["_source"]
        a = wazuh._slim(s)
        a["ts"] = s.get("@timestamp")
        a["fim_path"] = (s.get("syscheck") or {}).get("path")
        a["fim_event"] = (s.get("syscheck") or {}).get("event")
        out.append(a)
    return out


def _plist(value):
    """Comma-separated paths/patterns from a rule setting, lower-cased, trailing slashes dropped."""
    return [x.strip().lower().rstrip("\\/") for x in str(value or "").split(",") if x.strip()]


def _under(path, pattern):
    """True if path is pattern itself, lies inside it, or matches it as a * wildcard."""
    import fnmatch
    path = path.lower()
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(path, pattern + "\\*") \
            or fnmatch.fnmatchcase(path, pattern + "/*")
    return path == pattern or path.startswith(pattern + "\\") or path.startswith(pattern + "/")


def _ip(ip):
    """Source IP worth tracking on a case (anything but loopback/empty)."""
    return ip if ip and ip not in ("127.0.0.1", "::1", "-") else None


def _groups(a):
    return {str(g).strip().lower() for g in (a.get("groups") or [])}


def _mitre(a, prefix):
    return any(str(m).startswith(prefix) for m in (a.get("mitre") or []))


def _count_failures(ip, minutes, agent_ids):
    body = {"size": 0, "query": {"bool": {"filter": [
        {"terms": {"agent.id": list(agent_ids)}},
        {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        {"terms": {"rule.groups": sorted(FAILED)}},
        {"bool": {"should": [{"term": {"data.srcip": ip}}, {"term": {"data.win.eventdata.ipAddress": ip}}],
                  "minimum_should_match": 1}},
    ]}}}
    return wazuh._search(body)["hits"]["total"]["value"]


def _failure_bursts(minutes, threshold):
    """[(ip, agent_id, count)] with >= threshold failed logins in the last `minutes`."""
    out = []
    for field in ("data.srcip", "data.win.eventdata.ipAddress"):
        body = {"size": 0, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
            {"terms": {"rule.groups": sorted(FAILED)}},
        ]}}, "aggs": {"ip": {"terms": {"field": field, "size": 100, "min_doc_count": threshold},
                             "aggs": {"ag": {"terms": {"field": "agent.id", "size": 50}}}}}}
        try:
            for b in wazuh._search(body)["aggregations"]["ip"]["buckets"]:
                for g in b["ag"]["buckets"]:
                    if g["doc_count"] >= threshold:
                        out.append((str(b["key"]), str(g["key"]), g["doc_count"]))
        except Exception:
            continue
    return out


def _failed_alerts(ip, agent_id, minutes, n=200):
    body = {"size": n, "sort": [{"timestamp": {"order": "desc"}}], "_source": wazuh.ALERT_FIELDS,
            "query": {"bool": {"filter": [
                {"term": {"agent.id": agent_id}},
                {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
                {"terms": {"rule.groups": sorted(FAILED)}},
                {"bool": {"should": [{"term": {"data.srcip": ip}}, {"term": {"data.win.eventdata.ipAddress": ip}}],
                          "minimum_should_match": 1}},
            ]}}}
    return [wazuh._slim(h["_source"]) for h in wazuh._search(body)["hits"]["hits"]]


# ---------- case grouping + playbook ----------
class Engine:
    def __init__(self, db):
        self.db = db
        self.cfg = settings(db)
        self.groups = wazuh.approved_groups()            # agent id -> {clients}
        self.sups = {}
        self.fail_cache = {}
        self.stats = {"alerts": 0, "opened": 0, "updated": 0}
        self.intel = {}

    def load_intel(self, alerts):
        """Look up every IP / domain / hash in this batch against the threat-intel feeds (one query)."""
        import intel
        vals = set()
        for a in alerts:
            vals.update(filter(None, (a.get("src_ip"), a.get("dst_ip"), a.get("dns_query"), a.get("sha256"))))
            vals.update(intel.parse_hashes(a.get("hashes")))
        self.intel = intel.lookup(self.db, vals) if vals else {}

    def maintenance(self, agent_id):
        """True while an analyst has marked this machine as in planned maintenance."""
        until = kv_get(self.db, f"maint:{agent_id}")
        try:
            return bool(until) and float(until.split("|")[0]) > time.time()
        except ValueError:
            return False

    def failures(self, ip, agent_id, minutes):
        k = (ip, agent_id, minutes)
        if k not in self.fail_cache:
            self.fail_cache[k] = _count_failures(ip, minutes, [agent_id])
        return self.fail_cache[k]

    def on(self, key):
        return self.cfg[key]["enabled"]

    def p(self, key, name):
        return self.cfg[key]["params"][name]

    def clients_of(self, agent_id):
        return self.groups.get(str(agent_id), set())

    def suppressed(self, client, a):
        if client not in self.sups:
            self.sups[client] = soc._active_suppressions(self.db, client)
        return any(soc._matches(s, a) for s in self.sups[client])

    def raise_case(self, rule, client, group, title, reason, alerts, severity=None, source_ip=None):
        """Open a case, or add alerts to the open case with the same group key."""
        db = self.db
        alerts = [a for a in alerts if a.get("id") and not self.suppressed(client, a)] if alerts else []
        gk = f"{client}|{rule}|{group}"[:200]
        sev = severity or self.cfg[rule]["severity"]
        open_case = (db.query(Case).filter(Case.group_key == gk, Case.status.notin_(soc.CLOSED))
                     .order_by(Case.created.desc()).first())
        # Correlate by attacker: one open case per (client, source IP), whatever rule fired first.
        if open_case is None and source_ip:
            open_case = (db.query(Case).filter(Case.client == client, Case.source_ip == source_ip,
                                               Case.status.notin_(soc.CLOSED))
                         .order_by(Case.created.desc()).first())
        # Correlate by machine: host-change rules on the same machine within 2 h form one incident
        # (one software install touches passwd, shadow, group and adds a user: that is one story).
        if open_case is None and rule in HOST_RULES:
            agent_id = group.split("|")[0]
            for c in (db.query(Case).filter(Case.client == client, Case.rule_key.in_(HOST_RULES),
                                            Case.status.notin_(soc.CLOSED), Case.created > time.time() - 7200)
                      .order_by(Case.created.desc())):
                if (c.group_key or "").split("|")[2:3] == [agent_id]:
                    open_case = c
                    break
        if open_case is not None:
            n = soc.link_alerts(db, open_case, alerts, ACTOR) if alerts else 0
            new_rule = rule != open_case.rule_key and f"[{RULES[rule]['label']}]" not in (open_case.reason or "")
            if new_rule:
                open_case.reason = ((open_case.reason or "") + f" + [{RULES[rule]['label']}] {reason}")[:400]
                soc._event(db, open_case, ACTOR, "correlate", f"Correlated: {RULES[rule]['label']}. {reason}")
                if SEV_RANK.get(sev, 0) > SEV_RANK.get(open_case.severity, 0):
                    soc._event(db, open_case, ACTOR, "severity", f"Severity {open_case.severity} → {sev} (escalated by {RULES[rule]['label']})")
                    open_case.severity = sev
                    notify(db, open_case.client, f"⬆️ Yeam {soc.case_ref(open_case.id)} escalated to {sev.upper()}\n"
                                                 f"{open_case.title}\n{RULES[rule]['label']}: {reason}", open_case.assignee)
                db.commit()
                apply_response(db, open_case, rule, self.cfg)
            elif n:
                link_event(db, open_case, n, RULES[rule]["label"])
            if n or new_rule:
                db.commit()
                self.stats["updated"] += 1
            return None
        # Respect the analyst: a pattern closed as false positive in the last 24h stays closed.
        # Not for file changes: a case there covers a whole folder, and dismissing one burst of
        # noise must not hide a planted task later (tune ignore_paths / ignore_modified instead).
        fp = None if rule == "fim_critical" else (
            db.query(Case).filter(Case.group_key == gk, Case.status == "false_positive",
                                  Case.resolved > time.time() - 86400).first())
        if fp is not None:
            return None
        if rule != "agent_offline" and not alerts:
            return None
        c = soc.open_case(db, client, title, sev, ACTOR, alerts, None, source_ip=source_ip,
                          rule_key=rule, group_key=gk, reason=f"[{RULES[rule]['label']}] {reason}")
        self.stats["opened"] += 1
        playbook(db, c, self.cfg)
        return c

    # ----- per-alert rules -----
    def scan(self, alerts):
        batches = {}   # (rule, client, group) -> [title, reason, alerts, severity, source_ip]

        def add(rule, a, group, title, reason, severity=None, source_ip=None):
            for client in self.clients_of(a.get("agent_id")):
                k = (rule, client, group)
                if k not in batches:
                    batches[k] = [title, reason, [], severity, source_ip]
                batches[k][2].append(a)

        if self.on("threat_intel"):
            try:
                self.load_intel(alerts)
            except Exception as e:
                print("intel lookup failed:", type(e).__name__, flush=True)
        for a in alerts:
            g = _groups(a)
            lvl = a.get("level") or 0
            if (a.get("description") or "").lower().startswith("wazuh agent stopped"):
                until = kv_get(self.db, f"expected_restart:{a.get('agent_id')}")
                if until and float(until) > time.time():
                    continue   # restart caused by a config push from Yeam itself
            maint = self.maintenance(a.get("agent_id"))
            agent = a.get("agent") or "?"
            text = " ".join(filter(None, [a.get("description"), a.get("win_message"), a.get("log")]))
            sysmon = "sysmon" in " ".join(g)
            if self.on("critical_alert") and lvl >= self.p("critical_alert", "min_level") and not g & SKIP_GROUPS \
                    and not (sysmon and self.on("suspicious_process")):   # Sysmon has its own rule (one case per machine)
                add("critical_alert", a, f"{a.get('rule_id')}|{a.get('agent_id')}",
                    f"Critical alert on {agent}: {a.get('description')}",
                    f"Level {lvl} alert “{a.get('description')}” (rule {a.get('rule_id')}) on {agent}"
                    + (f" from {a.get('src_ip')}." if a.get("src_ip") else "."), source_ip=_ip(a.get("src_ip")))
            if maint:
                self.stats["maintenance"] = self.stats.get("maintenance", 0) + 1
            if not maint and self.on("defense_evasion") and (_mitre(a, "T1562") or EVASION_TEXT.search(text or "")):
                add("defense_evasion", a, str(a.get("agent_id")),
                    f"Security tool disabled on {agent}",
                    f"“{a.get('description')}” on {agent}. Attackers disable protection before acting (MITRE T1562).")
            if not maint and self.on("privilege_change") and lvl >= self.p("privilege_change", "min_level") and (
                    g & PRIV_GROUPS or str(a.get("win_event_id") or "") in PRIV_EVENTS
                    or _mitre(a, "T1136") or PRIV_TEXT.search(text or "")):
                who = a.get("win_target_user") or a.get("win_subject_user") or ""
                add("privilege_change", a, str(a.get("agent_id")),
                    f"Privilege change on {agent}" + (f": {who}" if who else ""),
                    f"“{a.get('description')}” on {agent}" + (f" (account {who})" if who else "") +
                    ". Confirm this change was planned (MITRE T1098/T1136).")
            if not maint and self.on("fim_critical") and a.get("fim_path"):
                path = a["fim_path"].lower()
                root = next((w for w in _plist(self.p("fim_critical", "paths")) if _under(path, w)), None)
                if root is None:
                    pass
                elif any(_under(path, q) for q in _plist(self.p("fim_critical", "ignore_paths"))):
                    pass   # e.g. Windows "Soft Landing" tips tasks, recreated with random names at every logon
                elif a.get("fim_event") == "modified" and any(_under(path, q) for q in _plist(self.p("fim_critical", "ignore_modified"))):
                    pass   # updaters rewriting their own tasks; new or deleted files there still alert
                else:
                    # One case per machine and watched location (not per file), so a burst of changes stays together.
                    add("fim_critical", a, f"{a.get('agent_id')}|{root}",
                        f"Critical file changes on {agent}: {root}",
                        f"{a['fim_path']} was {a.get('fim_event') or 'changed'} on {agent}.")
            if self.intel:
                import intel
                hits = [(v, w) for v, w in (("source IP", a.get("src_ip")), ("destination IP", a.get("dst_ip")),
                                            ("DNS query", a.get("dns_query")), ("file hash", a.get("sha256")))
                        if w and str(w).lower() in self.intel]
                hits += [("process hash", h) for h in intel.parse_hashes(a.get("hashes")) if h in self.intel]
                for what, value in hits[:1]:
                    hit = self.intel[str(value).lower()]
                    ip = value if "IP" in what and soc.is_public(value) else None
                    add("threat_intel", a, str(value).lower(),
                        f"Threat-intel match on {agent}: {value}",
                        f"{what} {value} is on {hit['source']} ({hit['label'] or hit['kind']}). Seen in “{a.get('description')}”"
                        + (f" by {a['process']}" if a.get("process") else "") + f" on {agent}.", source_ip=ip)
            if not maint and self.on("suspicious_process") and sysmon \
                    and lvl >= self.p("suspicious_process", "min_level"):
                proc = (a.get("process") or "").split("\\")[-1]
                add("suspicious_process", a, f"{a.get('agent_id')}|{a.get('rule_id')}",
                    f"Suspicious process on {agent}: {a.get('description')}",
                    f"Sysmon: “{a.get('description')}” on {agent}" + (f" ({proc}" + (f", parent {a['parent'].split(chr(92))[-1]}" if a.get("parent") else "") + ")" if proc else "")
                    + (f". Command: {a['cmdline'][:160]}" if a.get("cmdline") else "") + ".")
            if self.on("brute_success") and g & SUCCESS:
                ip = a.get("src_ip")
                if ip and ip not in ("127.0.0.1", "::1"):
                    n = self.failures(ip, a.get("agent_id"), self.p("brute_success", "window_minutes"))
                    if n >= self.p("brute_success", "failures"):
                        add("brute_success", a, f"{ip}|{a.get('agent_id')}",
                            f"Possible account compromise: login from {ip} after {n} failures",
                            f"{n} failed logins from {ip} in {self.p('brute_success', 'window_minutes')} min, then a "
                            f"successful login on {agent}" + (f" as {a.get('win_target_user')}" if a.get("win_target_user") else "") +
                            ". Verify with the account owner; reset the password if unexpected.",
                            source_ip=_ip(ip))
        for (rule, client, group), (title, reason, items, sev, ip) in batches.items():
            self.raise_case(rule, client, group, title, reason, items, sev, ip)

    # ----- window / state rules -----
    def brute(self):
        if not self.on("brute_force"):
            return
        mins, need = self.p("brute_force", "window_minutes"), self.p("brute_force", "failures")
        for ip, agent_id, n in _failure_bursts(mins, need):
            alerts = _failed_alerts(ip, agent_id, mins)
            agent = alerts[0]["agent"] if alerts else agent_id
            for client in self.clients_of(agent_id):
                self.raise_case("brute_force", client, f"{ip}|{agent_id}",
                                f"Brute force from {ip} on {agent}",
                                f"{n} failed logins from {ip} on {agent} within {mins} min (MITRE T1110).",
                                alerts, source_ip=_ip(ip))

    def known_bad(self):
        if not self.on("known_bad_ip"):
            return
        floor = self.p("known_bad_ip", "min_score")
        for ip, agents in wazuh.recent_source_ips(2).items():
            if not soc.is_public(ip):
                continue
            rep = self.db.get(IpReputation, ip)
            if rep is None or rep.score < floor:
                continue
            for agent_id in agents:
                for client in self.clients_of(agent_id):
                    ids = [a["id"] for a in wazuh.client_agents(client)]
                    alerts = wazuh.alerts_from_ip(ip, ids, hours=24)
                    where = f"{rep.country}, " if rep.country else ""
                    self.raise_case(
                        "known_bad_ip", client, ip, f"Known malicious IP {ip}",
                        f"AbuseIPDB confidence {rep.score}/100 ({where}{rep.reports or 0} reports"
                        f"{', Tor exit node' if rep.is_tor else ''}). {len(alerts)} alert(s) from this IP in 24h.",
                        alerts, severity="critical" if rep.score >= 90 else None, source_ip=ip)

    def offline(self):
        if not self.on("agent_offline"):
            return
        limit = self.p("agent_offline", "minutes") * 60
        now = dt.datetime.now(dt.timezone.utc)
        try:
            agents = wazuh.list_agents()
        except Exception:
            return
        for a in agents:
            if a.get("id") == "000" or a.get("status") not in ("disconnected",):
                continue
            seen = a.get("lastKeepAlive")
            try:
                last = dt.datetime.fromisoformat(str(seen).replace("Z", "+00:00"))
            except ValueError:
                continue
            gap = (now - last).total_seconds()
            if gap < limit or gap > 7 * 86400:   # ignore long-dead machines
                continue
            for client in self.clients_of(a["id"]):
                self.raise_case("agent_offline", client, a["id"], f"Machine offline: {a.get('name')}",
                                f"{a.get('name')} ({a.get('ip') or 'no IP'}) has not reported for "
                                f"{int(gap // 60)} min (last seen {seen}).", [])

    def back_online(self):
        """Note on open offline cases when the machine reports again (the analyst still closes it)."""
        open_ = self.db.query(Case).filter(Case.rule_key == "agent_offline", Case.status.notin_(soc.CLOSED)).all()
        if not open_:
            return
        try:
            status = {a["id"]: a.get("status") for a in wazuh.list_agents()}
        except Exception:
            return
        for c in open_:
            agent_id = (c.group_key or "").split("|")[-1]
            if status.get(agent_id) == "active" and kv_get(self.db, f"online_noted:{c.id}") is None:
                soc._event(self.db, c, ACTOR, "note", "Machine is reporting again. Close the case if the outage is explained.")
                self.db.commit()
                kv_set(self.db, f"online_noted:{c.id}", "1")


def link_event(db, case, n, label):
    """One running timeline line per rule for new alerts, instead of a new line every cycle."""
    import re as _re
    from db import CaseEvent
    last = (db.query(CaseEvent).filter_by(case_id=case.id).order_by(CaseEvent.ts.desc(), CaseEvent.id.desc()).first())
    m = _re.match(r"^\+(\d+) new alert\(s\) matched “(.+)”", last.text) if last and last.kind == "link" else None
    if m and m.group(2) == label and time.time() - last.ts < 6 * 3600:
        last.text = f"+{int(m.group(1)) + n} new alert(s) matched “{label}”"
        last.ts = case.updated = time.time()
    else:
        soc._event(db, case, ACTOR, "link", f"+{n} new alert(s) matched “{label}”")


def apply_response(db, case, rule, cfg):
    """Containment policy for the rule: auto-block, recommend a block, or nothing."""
    import respond
    pol = cfg[rule]["params"].get("response", "none")
    if pol == "none" or not case.source_ip or case.action_state == "done":
        return
    ip = case.source_ip
    if pol == "auto":
        ok, why = respond.can_auto_block(db, ip)
        if ok:
            done, msg = respond.block(db, case, ACTOR)
            if done:
                if case.status == "new":
                    case.status = "contained"   # automation does not set acked: MTTA stays human
                    soc._event(db, case, ACTOR, "status", "Status new → contained (auto-contained by playbook). Please review.")
                db.commit()
                return
            why = msg
        soc._event(db, case, ACTOR, "action", f"Auto-block skipped: {why}")
    why_not = respond.protected(db, ip)
    if why_not:
        case.action_state = None
        case.action_detail = f"Block not possible: {ip} is {why_not}"
    else:
        case.action_state = "recommended"
        case.action_detail = f"Recommended: block {ip} on the attacked machine(s)"
        soc._event(db, case, ACTOR, "action", f"Recommended action: block {ip}. Waiting for an analyst decision.")
    db.commit()


def playbook(db, case, cfg=None):
    """SOAR steps for a new automatic case: assign, contain/recommend, notify, hand to Shuffle."""
    who = auto_assign(db, case)
    apply_response(db, case, case.rule_key, cfg or settings(db))
    state = ("🛡 Auto-contained: " + (case.action_detail or "")) if case.action_state == "done" else \
            ("⚖️ Needs decision: " + (case.action_detail or "")) if case.action_state == "recommended" else \
            ("⚖️ Needs analyst decision." + (f" ({case.action_detail})" if case.action_detail else ""))
    msg = (f"🚨 Yeam {soc.case_ref(case.id)} · {case.severity.upper()}\n{case.title}\nClient: {case.client}\n"
           f"{case.reason or ''}\n{state}\n" + (f"Assigned to {who}." if who else "Unassigned: please pick it up."))
    notify(db, case.client, msg, who)
    hook = os.environ.get("SHUFFLE_CASE_WEBHOOK")
    if hook:
        import shuffle_client
        try:
            shuffle_client.trigger("SHUFFLE_CASE_WEBHOOK", {
                "case_id": case.id, "ref": soc.case_ref(case.id), "client": case.client, "title": case.title,
                "severity": case.severity, "rule": case.rule_key, "source_ip": case.source_ip,
                "assignee": who, "reason": case.reason})
            soc._event(db, case, ACTOR, "note", "Sent to Shuffle playbook.")
            db.commit()
        except shuffle_client.ShuffleError as e:
            print("case webhook failed:", e, flush=True)


def auto_assign(db, case):
    mode = kv_get(db, "assign_mode", "round_robin")
    if mode == "none":
        return None
    people = soc.assignees(client=case.client, user=db.query(User).filter_by(role="admin").first() or
                           User(role="admin"), db=db)
    if not people:
        return None
    who = None
    if mode == "oncall":
        oc = kv_get(db, "assign_oncall")
        who = oc if oc in people else None
    if who is None:   # round robin (also the on-call fallback)
        key = f"rr:{case.client}"
        last = kv_get(db, key)
        who = people[(people.index(last) + 1) % len(people)] if last in people else people[0]
        kv_set(db, key, who)
    case.assignee = who
    soc._event(db, case, ACTOR, "assign", f"Auto-assigned to {who} ({'on-call' if mode == 'oncall' else 'rotation'})")
    db.commit()
    return who


def notify(db, client, text, assignee=None):
    if not os.environ.get("TELEGRAM_BOT_TOKEN"):
        return
    try:
        import notifier
        chats = set()
        if assignee:
            u = db.query(User).filter_by(username=assignee).first()
            link = db.get(TelegramLink, u.id) if u else None
            if link:
                chats.add(link.chat_id)
        if not chats:
            chats = notifier.recipients(db, {client})
        for chat_id in chats:
            if notifier.allowed(chat_id):
                notifier.tg("sendMessage", chat_id=chat_id, text=text[:3500])
    except Exception as e:
        print("telegram failed:", type(e).__name__, flush=True)


def cycle(db):
    """One detection pass. Returns stats."""
    t0 = time.time()
    cursor = kv_get(db, "detect_ts")
    if cursor is None:   # first run: look back 15 minutes, not the whole history
        cursor = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    eng = Engine(db)
    alerts = _fetch_since(cursor)
    eng.stats["alerts"] = len(alerts)
    if alerts:
        eng.scan(alerts)
        kv_set(db, "detect_ts", alerts[-1]["ts"])
    elif kv_get(db, "detect_ts") is None:
        kv_set(db, "detect_ts", cursor)
    eng.brute()
    eng.known_bad()
    eng.offline()
    eng.back_online()
    try:
        import metrics
        eng.stats["sla_notes"] = metrics.sla_watch(db)
    except Exception as e:
        print("sla watch failed:", type(e).__name__, flush=True)
    eng.stats["ms"] = int((time.time() - t0) * 1000)
    eng.stats["at"] = time.time()
    kv_set(db, "detect_last", json.dumps(eng.stats))
    if eng.stats["opened"] or eng.stats["updated"]:
        print(f"detect: {eng.stats}", flush=True)
    return eng.stats


# ---------- Automation settings API (admin) ----------
router = APIRouter(prefix="/automation")


class RulePatch(BaseModel):
    enabled: bool | None = None
    severity: str | None = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    params: dict | None = None


class AssignPatch(BaseModel):
    mode: str = Field(pattern=r"^(round_robin|oncall|none)$")
    oncall: str | None = Field(default=None, max_length=64)


@router.get("")
def get_automation(user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    cfg = settings(db)
    try:
        last = json.loads(kv_get(db, "detect_last", "null") or "null")
    except ValueError:
        last = None
    since = time.time() - 7 * 86400
    counts = {}
    for c in db.query(Case).filter(Case.created_by == ACTOR, Case.created > since):
        counts[c.rule_key] = counts.get(c.rule_key, 0) + 1
    return {
        "rules": [{"key": k, "label": d["label"], "about": d["about"], "defaults": d["params"],
                   "cases_7d": counts.get(k, 0), **cfg[k]} for k, d in RULES.items()],
        "assign": {"mode": kv_get(db, "assign_mode", "round_robin"), "oncall": kv_get(db, "assign_oncall")},
        "staff": [u.username for u in db.query(User).filter(User.active.is_(True), User.role.in_(("admin", "analyst")))
                  .order_by(User.username)],
        "last_run": last,
        "shuffle_hook": bool(os.environ.get("SHUFFLE_CASE_WEBHOOK")),
        "can_edit": user.role == "admin",
    }


@router.put("/rules/{key}")
def put_rule(body: RulePatch, key: str = Path(..., pattern=r"^[a-z_]{3,40}$"),
             user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if key not in RULES:
        raise HTTPException(status_code=404, detail="Unknown rule")
    cur = settings(db)[key]
    params = dict(cur["params"])
    for p, v in (body.params or {}).items():
        if p not in RULES[key]["params"]:
            raise HTTPException(status_code=422, detail=f"Unknown setting: {p[:40]}")
        default = RULES[key]["params"][p]
        if p == "response":
            if v not in RESPONSES:
                raise HTTPException(status_code=422, detail="response must be auto, recommend or none")
        elif isinstance(default, int):
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise HTTPException(status_code=422, detail=f"{p} must be a number")
            if not 1 <= v <= 100000:
                raise HTTPException(status_code=422, detail=f"{p} is out of range")
        else:
            v = str(v)[:1000]
        params[p] = v
    row = db.get(AutomationRule, key) or AutomationRule(key=key, enabled=True, severity=cur["severity"], params="{}")
    row.enabled = cur["enabled"] if body.enabled is None else body.enabled
    row.severity = body.severity or cur["severity"]
    row.params = json.dumps(params)
    db.merge(row)
    db.commit()
    audit.record(db, user.username, "automation.rule", key,
                 f"enabled={row.enabled} severity={row.severity} params={row.params}"[:300])
    return settings(db)[key]


@router.put("/assign")
def put_assign(body: AssignPatch, user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if body.mode == "oncall":
        u = db.query(User).filter_by(username=body.oncall or "").first()
        if u is None or not u.active or u.role not in ("admin", "analyst"):
            raise HTTPException(status_code=422, detail="Pick an active admin or analyst for on-call")
    kv_set(db, "assign_mode", body.mode)
    kv_set(db, "assign_oncall", body.oncall or "")
    audit.record(db, user.username, "automation.assign", body.mode, body.oncall or "")
    return {"mode": body.mode, "oncall": body.oncall}


@router.get("/health")
def platform_health(user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    """Last watchdog run and last backup, for the Platform health card."""
    def load(k):
        try:
            return json.loads(kv_get(db, k, "null") or "null")
        except ValueError:
            return None
    return {"watchdog": load("watchdog_last"), "backup": load("backup_last")}



# ---------- planned maintenance (change window) ----------
class Maintenance(BaseModel):
    minutes: int = Field(ge=0, le=480)
    reason: str = Field(default="", max_length=200)


@router.post("/machines/{client}/{agent_id}/maintenance")
def set_maintenance(body: Maintenance, client: str = Path(..., pattern=auth.CLIENT_NAME),
                    agent_id: str = Path(..., pattern=r"^[0-9]{3,6}$"),
                    user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    """Pause host-change rules (file changes, privilege changes, security tool) for a machine."""
    soc._can(user, client)
    if agent_id not in [a["id"] for a in wazuh.client_agents(client)]:
        raise HTTPException(status_code=404, detail="Machine not found")
    if body.minutes == 0:
        kv_set(db, f"maint:{agent_id}", "0")
        audit.record(db, user.username, "maintenance.end", f"{client}/{agent_id}", "")
        return {"agent_id": agent_id, "until": None}
    until = time.time() + body.minutes * 60
    kv_set(db, f"maint:{agent_id}", f"{until}|{user.username}|{body.reason.strip()[:150]}")
    audit.record(db, user.username, "maintenance.start", f"{client}/{agent_id}",
                 f"{body.minutes} min: {body.reason.strip()[:200]}")
    return {"agent_id": agent_id, "until": until}


def maintenance_info(db, agent_id):
    raw = kv_get(db, f"maint:{agent_id}")
    if not raw or raw == "0":
        return None
    parts = (raw.split("|") + ["", ""])[:3]
    try:
        until = float(parts[0])
    except ValueError:
        return None
    return {"until": until, "by": parts[1], "reason": parts[2]} if until > time.time() else None
