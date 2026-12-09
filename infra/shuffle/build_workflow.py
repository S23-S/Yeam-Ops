"""Create (or update) the Shuffle workflow "Yeam Case Enrichment" through the Shuffle API.

Run on the Yeam server:  venv/bin/python ../infra/shuffle/build_workflow.py
Needs SHUFFLE_API_KEY in backend/.env. Reuses the callback URL and X-Yeam-Secret header of the
existing "Yeam IP Lookup" workflow (they are never printed) and writes the new webhook URL to
SHUFFLE_CASE_WEBHOOK in backend/.env.
Optional: VT_API_KEY / OTX_API_KEY in backend/.env become Shuffle workflow variables.
"""
import copy
import json
import os
import pathlib
import sys
import uuid

import requests

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENV = ROOT / "backend" / ".env"
SHUFFLE = os.environ.get("SHUFFLE_URL", "http://127.0.0.1:5001")
NAME = "Yeam Case Enrichment"


def env():
    out = {}
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


E = env()
H = {"Authorization": "Bearer " + E.get("SHUFFLE_API_KEY", "")}


def api(method, path, **kw):
    r = requests.request(method, SHUFFLE + path, headers=H, timeout=30, **kw)
    if r.status_code >= 300:
        sys.exit(f"{method} {path} -> {r.status_code}: {r.text[:200]}")
    return r.json() if r.content else {}


def param(name, value, template=None):
    p = copy.deepcopy(template) if template else {
        "description": "", "id": "", "example": "", "multiline": False, "multiselect": False, "options": None,
        "action_field": "", "variant": "", "required": False, "configuration": False, "tags": None,
        "schema": {"type": "string"}, "skip_multicheck": False, "custom_value": False, "value_replace": None,
        "unique_toggled": False, "error": "", "hidden": False}
    p["name"], p["value"] = name, value
    return p


def main():
    flows = api("GET", "/api/v1/workflows")
    lookup = next(w for w in flows if w["name"] == "Yeam IP Lookup")
    post_t = next(a for a in lookup["actions"] if a["name"] == "POST")
    trig_t = lookup["triggers"][0]
    cb_url = next(p["value"] for p in post_t["parameters"] if p["name"] == "url")
    headers = next(p["value"] for p in post_t["parameters"] if p["name"] == "headers")
    update_url = cb_url.replace("/respond/callback", "/respond/case-update")

    wf = next((w for w in flows if w["name"] == NAME), None)
    if wf is None:
        wf = api("POST", "/api/v1/workflows", json={"name": NAME, "description":
                 "New Yeam case -> Shodan / VirusTotal / OTX enrichment -> note on the case"})
        wf = api("GET", f"/api/v1/workflows/{wf['id']}")
    old_trigger = (wf.get("triggers") or [{}])[0].get("id")

    tools = next(a for a in api("GET", "/api/v1/apps") if a["name"] == "Shuffle Tools")
    code = (ROOT / "infra" / "shuffle" / "enrich_case.py").read_text()

    enrich = copy.deepcopy(post_t)
    enrich.update({"app_name": tools["name"], "app_version": tools["app_version"], "app_id": tools["id"],
                   "name": "execute_python", "label": "enrich", "id": str(uuid.uuid4()),
                   "description": "Look up the case indicators", "large_image": tools.get("large_image", ""),
                   "position": {"x": 300, "y": 300}, "isStartNode": True,
                   "parameters": [param("code", code, post_t["parameters"][1])]})
    enrich["parameters"][0]["multiline"] = True
    post = copy.deepcopy(post_t)
    post.update({"label": "post_to_yeam", "id": str(uuid.uuid4()), "position": {"x": 560, "y": 300},
                 "isStartNode": False, "description": "Write the result back to the Yeam case"})
    for p in post["parameters"]:
        if p["name"] == "url":
            p["value"] = update_url
        elif p["name"] == "body":
            p["value"] = "$enrich.message"
        elif p["name"] == "headers":
            p["value"] = headers

    trig = copy.deepcopy(trig_t)
    tid = old_trigger or str(uuid.uuid4())
    hook_url = trig_t["parameters"][0]["value"].rsplit("webhook_", 1)[0] + "webhook_" + tid
    trig.update({"id": tid, "label": "New Yeam case", "position": {"x": 60, "y": 300},
                 "status": "running" if old_trigger else "uninitialized"})
    for p in trig["parameters"]:
        if p["name"] == "url":
            p["value"] = hook_url

    wf_vars = []
    for name, envkey in (("vt_api_key", "VT_API_KEY"), ("otx_api_key", "OTX_API_KEY")):
        wf_vars.append({"id": str(uuid.uuid4()), "name": name, "description": "", "value": E.get(envkey, "")})

    wf.update({"actions": [enrich, post], "triggers": [trig], "start": enrich["id"], "workflow_variables": wf_vars,
               "branches": [
                   {"id": str(uuid.uuid4()), "source_id": tid, "destination_id": enrich["id"], "label": "",
                    "has_errors": False, "conditions": [], "decorator": False, "parent_controlled": False,
                    "source_parent": ""},
                   {"id": str(uuid.uuid4()), "source_id": enrich["id"], "destination_id": post["id"], "label": "",
                    "has_errors": False, "conditions": [], "decorator": False, "parent_controlled": False,
                    "source_parent": ""}]})
    api("PUT", f"/api/v1/workflows/{wf['id']}", json=wf)

    if not old_trigger:
        api("POST", "/api/v1/hooks/new", json={
            "name": trig["label"], "type": "webhook", "id": tid, "workflow": wf["id"], "start": enrich["id"],
            "environment": trig.get("environment") or "onprem", "auth": "", "custom_response": "",
            "version": "", "version_timeout": 15})
        trig["status"] = "running"
        api("PUT", f"/api/v1/workflows/{wf['id']}", json=wf)

    lines = [l for l in ENV.read_text().splitlines() if not l.startswith("SHUFFLE_CASE_WEBHOOK=")]
    lines.append("SHUFFLE_CASE_WEBHOOK=" + hook_url)
    ENV.write_text("\n".join(lines) + "\n")
    os.chmod(ENV, 0o600)
    print(json.dumps({"workflow": wf["id"], "webhook_set": True, "virustotal": bool(E.get("VT_API_KEY")),
                      "otx": bool(E.get("OTX_API_KEY"))}))


if __name__ == "__main__":
    main()
