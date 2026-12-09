# Yeam Ops: "Enrich case" step of the Shuffle workflow "Yeam Case Enrichment".
# Runs in Shuffle Tools -> execute_python. Shuffle fills in the execution markers below
# before running it. Only validated values are used here (case number, public IPs, domains,
# hashes: Yeam checks their format before sending), never free text from logs.
# Optional workflow variables: vt_api_key (VirusTotal), otx_api_key (AlienVault OTX).
import json

import requests


def as_list(raw):
    try:
        v = json.loads(raw)
    except ValueError:
        return []
    return [str(x) for x in v][:10] if isinstance(v, list) else []


def key(raw):
    raw = (raw or "").strip()
    return "" if raw.startswith("$") or len(raw) < 20 else raw


case_id = int("$exec.case_id")
ips = as_list(r"""$exec.indicators.ips""")
domains = as_list(r"""$exec.indicators.domains""")
hashes = as_list(r"""$exec.indicators.hashes""")
VT = key("$vt_api_key")
OTX = key("$otx_api_key")

lines, worst, vt_left = [], 0, 4          # VirusTotal free tier: 4 lookups a minute
TIMEOUT = 12


def get(url, headers=None):
    try:
        r = requests.get(url, headers=headers or {}, timeout=TIMEOUT)
        return r.status_code, (r.json() if r.content else {})
    except Exception as e:
        return 0, {"error": type(e).__name__}


def vt(kind, value):
    global vt_left, worst
    if not VT or vt_left <= 0:
        return None
    vt_left -= 1
    code, d = get(f"https://www.virustotal.com/api/v3/{kind}/{value}", {"x-apikey": VT})
    if code == 404:
        return "VirusTotal: not seen"
    if code != 200:
        return f"VirusTotal: lookup failed ({code})"
    st = ((d.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    mal, sus = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
    total = sum(int(v) for v in st.values() if isinstance(v, int))
    worst = max(worst, 3 if mal >= 5 else 2 if mal >= 1 or sus >= 3 else 0)
    return f"VirusTotal: {mal}/{total} engines malicious" + (f", {sus} suspicious" if sus else "")


def otx(kind, value):
    global worst
    if not OTX:
        return None
    code, d = get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{value}/general",
                  {"X-OTX-API-KEY": OTX})
    if code != 200:
        return None
    pulses = (d.get("pulse_info") or {}).get("count", 0)
    if pulses:
        worst = max(worst, 2)
        names = [p.get("name", "")[:50] for p in (d.get("pulse_info") or {}).get("pulses", [])[:2]]
        return f"OTX: in {pulses} threat report(s)" + (f" (e.g. {'; '.join(names)})" if names else "")
    return "OTX: no threat reports"


for ip in ips[:5]:
    parts = []
    code, d = get(f"https://internetdb.shodan.io/{ip}")
    if code == 200:
        ports = ", ".join(str(p) for p in (d.get("ports") or [])[:10]) or "none"
        vulns = d.get("vulns") or []
        tags = ", ".join(d.get("tags") or [])
        parts.append(f"Shodan: open ports {ports}" + (f"; {len(vulns)} known CVEs" if vulns else "")
                     + (f"; tags {tags}" if tags else ""))
    elif code == 404:
        parts.append("Shodan: no data")
    parts += [x for x in (vt("ip_addresses", ip), otx("IPv4", ip)) if x]
    lines.append(f"• IP {ip}: " + " | ".join(parts))

for dom in domains[:3]:
    parts = [x for x in (vt("domains", dom), otx("domain", dom)) if x]
    lines.append(f"• Domain {dom}: " + (" | ".join(parts) or "no sources configured"))

for h in hashes[:3]:
    parts = [x for x in (vt("files", h), otx("file", h)) if x]
    lines.append(f"• File {h[:16]}…: " + (" | ".join(parts) or "no sources configured"))

if not VT and not OTX:
    lines.append("(Add vt_api_key / otx_api_key workflow variables for VirusTotal and OTX.)")

verdict = {3: "malicious", 2: "suspicious"}.get(worst, "unknown" if not (VT or OTX) else "clean")
out = {"case_id": case_id, "source": "Shuffle", "verdict": verdict, "note": "\n".join(lines)[:1800] or "No results."}
if worst >= 3:
    out["severity"] = "critical"
print(json.dumps(out))
