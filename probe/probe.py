"""Sondeo 2 VPS: componentes de Statuspage y formato de feeds."""
import json, re
import requests
S = requests.Session()
S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"
out = {}
import traceback
def get(u, **kw):
    try:
        return S.get(u, timeout=25, **kw)
    except Exception as e:
        return e

for name, base in {"ionos": "https://www.ionos-status.com", "linode": "https://status.linode.com", "upcloud": "https://status.upcloud.com",
                   "scaleway": "https://status.scaleway.com", "hostinger": "https://statuspage.hostinger.com", "sered": "https://status.sered.net",
                   "clouding-sp": "https://clouding.statuspage.io", "clouding-sp2": "https://cloudingio.statuspage.io"}.items():
    r = get(base + "/api/v2/summary.json")
    if isinstance(r, Exception) or r.status_code != 200:
        out[name] = {"error": str(r)[:150] if isinstance(r, Exception) else r.status_code}; continue
    try:
        d = r.json()
    except Exception as e:
        out[name] = {"error": f"no JSON: {r.headers.get('content-type')} {r.url}"}; continue
    groups = {c["id"]: c["name"] for c in d.get("components", []) if c.get("group")}
    out[name] = {"page": d.get("page", {}).get("name"), "indicator": d["status"]["indicator"],
                 "components": [f'{groups.get(c.get("group_id"), "")} > {c["name"]} [{c["status"]}]' for c in d.get("components", []) if not c.get("group")],
                 "incidents": [(i["name"], [c["name"] for c in i.get("components", [])]) for i in d.get("incidents", [])]}

def sample_feed(u, n=4):
    r = get(u)
    if isinstance(r, Exception): return {"error": str(r)[:150]}
    items = re.findall(r"<(item|entry)\b.*?</\1>", r.text, re.S)
    return {"code": r.status_code, "n": len(items), "items": [re.sub(r"\s+", " ", re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", r.text, re.S)[i])[:900] for i in range(min(n, len(items)))]}

out["raiola-rss"] = sample_feed("https://status.raiolanetworks.com/rss")
out["hetzner-atom"] = sample_feed("https://status.hetzner.com/en.atom")
out["factoria-rss"] = sample_feed("https://status.factoriadigital.com/rss")
for k, u in {"raiola-api-components": "https://status.raiolanetworks.com/api/v1/components",
             "raiola-api-incidents": "https://status.raiolanetworks.com/api/v1/incidents?sort=id&order=desc&per_page=5",
             "factoria-kuma": "https://status.factoriadigital.com/api/status-page/sistemas",
             "factoria-kuma-hb": "https://status.factoriadigital.com/api/status-page/heartbeat/sistemas",
             "ibm-rss": "https://cloud.ibm.com/status/api/notifications/feed.rss",
             "clouding-status": "https://status.clouding.io/api/v2/summary.json"}.items():
    r = get(u)
    out[k] = {"error": str(r)[:150]} if isinstance(r, Exception) else {"code": r.status_code, "ct": r.headers.get("content-type", ""), "head": re.sub(r"\s+", " ", r.text[:1500])}
json.dump(out, open("probe/results-vps2.json", "w"), ensure_ascii=False, indent=1, default=str)
