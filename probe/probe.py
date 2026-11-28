"""Sondeo 2: M365 público, paneles de hosting y feeds PSIRT de fabricantes."""
import json, re, time, concurrent.futures as cf
import requests
S = requests.Session()
S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"
out = {}

def get(url, **kw):
    try:
        r = S.get(url, timeout=25, **kw)
        return r
    except Exception as e:
        return e

# 1) Microsoft 365: descubrir endpoints /api/... en el JS de status.cloud.microsoft
m = {}
r = get("https://status.cloud.microsoft/")
if isinstance(r, requests.Response):
    scripts = re.findall(r'<script[^>]+src="([^"]+)"', r.text)
    m["scripts"] = scripts
    found = set()
    for s in scripts[:8]:
        u = s if s.startswith("http") else "https://status.cloud.microsoft/" + s.lstrip("/")
        js = get(u)
        if isinstance(js, requests.Response):
            found |= set(re.findall(r'api/[A-Za-z0-9_/\-]{2,60}', js.text))
            m.setdefault("workloads", [])
            m["workloads"] += re.findall(r'"(m365[A-Za-z]+|[A-Za-z]+Consumer|[A-Za-z]+Enterprise)"', js.text)[:40]
    m["api_paths"] = sorted(found)[:80]
for name in ["m365", "M365", "office365", "O365", "microsoft365", "m365Enterprise", "Enterprise", "m365Business", "admin"]:
    rr = get(f"https://status.cloud.microsoft/api/posts/{name}")
    m[f"posts/{name}"] = (rr.status_code, rr.text[:300]) if isinstance(rr, requests.Response) else str(rr)[:120]
rr = get("https://status.cloud.microsoft/api/posts/m365Consumer")
if isinstance(rr, requests.Response):
    try: m["consumer_services"] = [(x["ServiceDisplayName"], x["ServiceWorkloadName"], x["Status"]) for x in rr.json()]
    except Exception as e: m["consumer_err"] = str(e)
out["m365"] = m

# 2) Paneles y webs de hosting
for k, u in {
    "arsys-home": "https://www.arsys.es/", "arsys-cp": "https://cp.arsys.es/", "arsys-panel2": "https://panel.arsys.es/login",
    "arsys-areacliente": "https://www.arsys.es/area-cliente", "acens-panel": "https://panel.acens.com/", "acens-cliente": "https://clientes.acens.com/",
    "plesk-web": "https://www.plesk.com/", "ionos-es-home": "https://www.ionos.es/",
}.items():
    r = get(u, allow_redirects=True)
    out[k] = {"code": r.status_code, "final": r.url} if isinstance(r, requests.Response) else {"error": str(r)[:150]}

# 3) Feeds PSIRT
FEEDS = {
    "fortinet": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "paloalto": "https://security.paloaltonetworks.com/rss.xml",
    "cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "sonicwall": "https://psirt.global.sonicwall.com/rss",
    "sonicwall2": "https://psirt.global.sonicwall.com/vuln-list/rss",
    "synology": "https://www.synology.com/en-global/security/advisory/rss",
    "synology2": "https://www.synology.com/rss/security_advisory",
    "qnap": "https://www.qnap.com/en/security-advisories/rss",
    "qnap2": "https://www.qnap.com/en/security-advisory/rss",
    "mikrotik": "https://blog.mikrotik.com/security/rss",
    "veeam": "https://www.veeam.com/kb_rss.xml",
    "ubiquiti": "https://community.ui.com/rss/releases/Security-Advisory-Bulletins",
    "sophos": "https://www.sophos.com/en-us/security-advisories/feed",
    "watchguard": "https://www.watchguard.com/wgrd-psirt/advisories/rss",
    "ivanti": "https://www.ivanti.com/blog/topics/security-advisory/rss",
    "proxmox": "https://forum.proxmox.com/forums/announcements.7/index.rss",
}
def feed(k, u):
    r = get(u, allow_redirects=True)
    if not isinstance(r, requests.Response):
        return k, {"error": str(r)[:150]}
    t = r.text
    items = re.findall(r"<(item|entry)\b", t)
    titles = re.findall(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", t, re.S)[1:6]
    dates = re.findall(r"<(?:pubDate|updated|published)>(.*?)</", t)[:3]
    return k, {"code": r.status_code, "ctype": r.headers.get("content-type", "")[:40], "final": r.url, "n_items": len(items),
               "titles": [re.sub(r"\s+", " ", x)[:120] for x in titles], "dates": dates,
               "sample_desc": re.sub(r"\s+", " ", (re.findall(r"<description>(.*?)</description>", t, re.S)[1:2] or [""])[0])[:400],
               "head": t[:200] if not items else ""}
with cf.ThreadPoolExecutor(12) as ex:
    out["feeds"] = dict(f.result() for f in [ex.submit(feed, k, u) for k, u in FEEDS.items()])
json.dump(out, open("probe/results2.json", "w"), ensure_ascii=False, indent=1)
print("ok")
