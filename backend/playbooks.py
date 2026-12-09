"""Investigation playbooks: a checklist per case type, so every analyst works a case the same way.

Steps are ticked in the case drawer; each tick is written to the case timeline (so it appears in
reports and the audit trail). State lives in KV "pb:<case id>".
"""
import json
import time

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel
from sqlalchemy.orm import Session

import soc
from db import KV, User, get_db

router = APIRouter()

PLAYBOOKS = {
    "brute_force": ("Brute force", [
        ("success", "Check whether any login from this IP succeeded", "Open the IP's investigation page: look at successful logins."),
        ("reputation", "Check the source IP reputation and threat-intel", "AbuseIPDB score, country, feeds."),
        ("accounts", "Identify the targeted accounts", "Are they real users, admins, or guessed names (admin, root, test)?"),
        ("contain", "Block the source IP (or record why not)", "Internal IPs: find the machine sending the attempts instead."),
        ("harden", "Confirm the service should be exposed; recommend MFA / lockout", ""),
    ]),
    "brute_success": ("Possible account compromise", [
        ("owner", "Contact the account owner: was this login them?", "Use a channel other than the possibly-compromised account."),
        ("sessions", "Review what the account did after the login", "Open the user's investigation page: processes, privilege changes, file changes."),
        ("reset", "Reset the password and revoke sessions if not confirmed", ""),
        ("block", "Block the source IP", ""),
        ("scope", "Check the same IP against other machines and accounts", "IP investigation page → machines."),
    ]),
    "critical_alert": ("Critical alert", [
        ("understand", "Read the alert and its rule: what exactly happened?", "MITRE technique links explain the attacker goal."),
        ("expected", "Confirm with the machine owner whether it was expected", ""),
        ("related", "Look for related activity on the machine (±1 h)", "Machine investigation page."),
        ("contain", "Contain if malicious (block IP, isolate, disable account)", ""),
        ("tune", "If benign: dismiss and add a suppression so it does not repeat", ""),
    ]),
    "defense_evasion": ("Security tool disabled", [
        ("who", "Find who or what disabled the protection", "Look at the user and process in the alert."),
        ("reenable", "Re-enable the protection on the machine", ""),
        ("activity", "Review what ran on the machine around that time", "Sysmon process events on the machine page."),
        ("scan", "Run a full antivirus scan", ""),
    ]),
    "privilege_change": ("Privilege change", [
        ("ticket", "Match the change to a change request or admin", ""),
        ("account", "Check the new / changed account and its group membership", ""),
        ("revert", "Revert the change if it was not approved", ""),
        ("actor", "If unapproved: investigate the account that made the change", ""),
    ]),
    "known_bad_ip": ("Known malicious IP", [
        ("what", "See what the IP did: which machines, which rules", "IP investigation page."),
        ("success", "Check for any successful login or connection", ""),
        ("block", "Block the IP", ""),
    ]),
    "threat_intel": ("Threat-intel match", [
        ("direction", "Inbound (attacker) or outbound (machine calling malware infrastructure)?", "Outbound = possible infection."),
        ("process", "Identify the process that connected / the file with the hash", "Sysmon events on the machine page."),
        ("isolate", "If outbound: isolate the machine from the network", ""),
        ("clean", "Remove the malware / reimage, then reset credentials used on it", ""),
        ("block", "Block the indicator (IP / domain) at the firewall", ""),
    ]),
    "suspicious_process": ("Suspicious process", [
        ("tree", "Review the process, its command line and parent", "Office or browser spawning PowerShell is a classic sign."),
        ("user", "Confirm with the user whether they ran it", ""),
        ("network", "Check network connections / DNS made by the process", ""),
        ("contain", "Kill the process and isolate the machine if malicious", ""),
        ("tune", "If legitimate admin tooling: dismiss and suppress", ""),
    ]),
    "fim_critical": ("Critical file changed", [
        ("diff", "Review what changed (file, diff, who)", "File integrity page shows the content diff for config files."),
        ("expected", "Match it to an update, install or admin change", "Use maintenance windows for planned work."),
        ("revert", "Revert the change if not expected", ""),
        ("persistence", "If unexpected: check for persistence (new task, service, startup item, SSH key)", ""),
    ]),
    "agent_offline": ("Machine offline", [
        ("reach", "Check whether the machine is powered on and on the network", ""),
        ("agent", "If on: check the Wazuh agent service is running", "Someone stopping the agent is suspicious."),
        ("explain", "Record the reason (maintenance, shutdown, network) and close", ""),
    ]),
}
GENERIC = ("General investigation", [
    ("scope", "Understand what happened and which machines / accounts are involved", ""),
    ("evidence", "Collect evidence in notes (alerts, screenshots, owner answers)", ""),
    ("contain", "Contain if malicious", ""),
    ("close", "Record the conclusion and close", ""),
])


def _kv(db, cid):
    row = db.get(KV, f"pb:{cid}")
    try:
        return json.loads(row.value) if row else {}
    except ValueError:
        return {}


def view(db, case):
    name, steps = PLAYBOOKS.get(case.rule_key or "", GENERIC)
    done = _kv(db, case.id)
    out = [{"id": sid, "text": text, "hint": hint or None, "done": sid in done,
            "by": done.get(sid, {}).get("by"), "ts": done.get(sid, {}).get("ts")} for sid, text, hint in steps]
    return {"name": name, "steps": out, "done": sum(1 for s in out if s["done"]), "total": len(out)}


class Tick(BaseModel):
    done: bool


@router.get("/cases/{cid}/playbook")
def get_playbook(cid: int = Path(..., ge=1), user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    return view(db, soc._get_case(db, user, cid))


@router.post("/cases/{cid}/playbook/{step}")
def tick(body: Tick, cid: int = Path(..., ge=1), step: str = Path(..., pattern=r"^[a-z_]{2,20}$"),
         user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    case = soc._get_case(db, user, cid)
    _, steps = PLAYBOOKS.get(case.rule_key or "", GENERIC)
    text = next((t for sid, t, _ in steps if sid == step), None)
    if text is None:
        raise HTTPException(status_code=404, detail="No such step")
    state = _kv(db, cid)
    if body.done == (step in state):
        return view(db, case)
    if body.done:
        state[step] = {"by": user.username, "ts": time.time()}
    else:
        state.pop(step, None)
    row = db.get(KV, f"pb:{cid}")
    if row:
        row.value = json.dumps(state)
    else:
        db.add(KV(key=f"pb:{cid}", value=json.dumps(state)))
    soc._event(db, case, user.username, "playbook", ("✓ " if body.done else "↺ Unchecked: ") + text)
    db.commit()
    return view(db, case)
