"""Sondeo 3 VPS: buscar enlaces a páginas de estado en las webs de hostings españoles."""
import json, re, concurrent.futures as cf
from urllib.parse import urljoin
import requests
S = requests.Session()
S.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) PanelSysAdmin/1.0"
SITES = {
    "clouding": ["https://clouding.io/", "https://help.clouding.io/"],
    "stackscale": ["https://www.stackscale.com/es/"], "gigas": ["https://gigas.com/es/", "https://gigas.com/"],
    "arsys": ["https://www.arsys.es/", "https://www.arsys.es/soporte"], "dinahosting": ["https://dinahosting.com/", "https://dinahosting.com/ayuda"],
    "cdmon": ["https://www.cdmon.com/es/"], "webempresa": ["https://www.webempresa.com/"], "hostinet": ["https://www.hostinet.com/"],
    "dondominio": ["https://www.dondominio.com/"], "loading": ["https://www.loading.es/"], "hostalia": ["https://www.hostalia.com/"],
    "nominalia": ["https://www.nominalia.com/"], "neodigit": ["https://www.neodigit.net/"], "axarnet": ["https://www.axarnet.es/"],
    "raiola": ["https://raiolanetworks.com/"], "contabo": ["https://contabo-status.com/"], "acens": ["https://www.acens.com/"],
}
RX = re.compile(r'href="([^"#]+)"[^>]*>([^<]{0,80})', re.I)
def scan(name, urls):
    found, notes = {}, []
    for u in urls:
        try:
            r = S.get(u, timeout=20, allow_redirects=True)
            notes.append(f"{u} -> {r.status_code} {r.url}")
            for href, text in RX.findall(r.text):
                full = urljoin(r.url, href)
                if re.search(r"status|estado|incidenc|uptime|statuspage|instatus|betteruptime|kuma", full + " " + text, re.I) and not re.search(r"\.(css|js|png|svg|jpg)$", full):
                    found[full] = text.strip()[:60]
            if name == "contabo":
                found["_scripts"] = re.findall(r'<script[^>]+src="([^"]+)"', r.text)[:10]
                found["_api"] = sorted(set(re.findall(r'["\'](/?api/[A-Za-z0-9_/\-.]+|https?://[^"\']+/api/[^"\']+)["\']', r.text)))[:20]
        except Exception as e:
            notes.append(f"{u} -> {type(e).__name__}: {str(e)[:90]}")
    return name, {"notes": notes, "links": dict(list(found.items())[:30])}
with cf.ThreadPoolExecutor(10) as ex:
    out = dict(f.result() for f in [ex.submit(scan, k, v) for k, v in SITES.items()])
json.dump(out, open("probe/results-vps3.json", "w"), ensure_ascii=False, indent=1, default=str)
