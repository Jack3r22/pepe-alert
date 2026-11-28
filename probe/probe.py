"""Sondeo: páginas de estado de proveedores de VPS/cloud que operan en España."""
import json, re, concurrent.futures as cf
import requests
S = requests.Session()
S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"

CANDIDATES = {
    # Españoles
    "clouding": ["https://status.clouding.io", "https://clouding.io/status"],
    "stackscale": ["https://status.stackscale.com"],
    "gigas": ["https://status.gigas.com", "https://estado.gigas.com"],
    "cdmon": ["https://estado.cdmon.com", "https://status.cdmon.com"],
    "raiola": ["https://status.raiolanetworks.com", "https://estado.raiolanetworks.com", "https://status.raiolanetworks.es"],
    "webempresa": ["https://status.webempresa.com", "https://estado.webempresa.com"],
    "hostinet": ["https://status.hostinet.com", "https://estado.hostinet.com"],
    "dondominio": ["https://status.dondominio.com", "https://estado.dondominio.com"],
    "loading": ["https://status.loading.es", "https://estado.loading.es"],
    "hostalia": ["https://status.hostalia.com", "https://estado.hostalia.com"],
    "nominalia": ["https://status.nominalia.com"],
    "sered": ["https://status.sered.net"],
    "neodigit": ["https://status.neodigit.net", "https://estado.neodigit.net"],
    "factoriadigital": ["https://status.factoriadigital.com"],
    "axarnet": ["https://status.axarnet.es"],
    "ionos-es": ["https://status.ionos.es", "https://www.ionos-status.com", "https://status.ionos.de"],
    "arsys": ["https://estado.arsys.es", "https://status.arsys.net"],
    "dinahosting": ["https://estado.dinahosting.com"],
    # Internacionales con centro de datos en España (Madrid/Barcelona)
    "vultr": ["https://status.vultr.com"],
    "linode": ["https://status.linode.com"],
    "upcloud": ["https://status.upcloud.com"],
    "oracle-oci": ["https://ocistatus.oraclecloud.com"],
    "kamatera": ["https://status.kamatera.com"],
    "ibm-cloud": ["https://cloud.ibm.com/status"],
    # Internacionales muy usados por pymes españolas
    "hetzner": ["https://status.hetzner.com", "https://www.hetzner-status.de"],
    "contabo": ["https://status.contabo.com", "https://contabo-status.com"],
    "scaleway": ["https://status.scaleway.com"],
    "hostinger": ["https://statuspage.hostinger.com", "https://status.hostinger.com"],
    "siteground": ["https://status.siteground.com"],
    "netcup": ["https://www.netcup-status.de"],
    "ovh-vps": ["https://bare-metal-servers.status-ovhcloud.com"],
    "aruba-it": ["https://status.aruba.it", "https://status.arubacloud.com"],
}
SUFFIXES = ["/api/v2/summary.json", "/summary.json", "/v2/summary.json", "/index.json", "/api/v1/components",
            "/history.rss", "/feed", "/feed.rss", "/rss", "/en.atom", "/pages/summary.json"]
GENERATORS = {"statuspage": r"statuspage|atlassian", "instatus": r"instatus", "betterstack": r"betteruptime|betterstack|better stack",
              "cachet": r"cachet", "uptimerobot": r"uptimerobot", "statusio": r"status\.io", "uptime.com": r"uptime\.com",
              "hund": r"hund\.io", "statuscast": r"statuscast", "sorryapp": r"sorryapp", "openstatus": r"openstatus",
              "uptimekuma": r"uptime kuma|uptime-kuma", "statuspal": r"statuspal", "incidentio": r"incident\.io"}

def probe(name, bases):
    res = {}
    for base in bases:
        r0 = {}
        try:
            r = S.get(base, timeout=20, allow_redirects=True)
            txt = r.text[:200000]
            r0 = {"code": r.status_code, "final": r.url, "server": r.headers.get("server", ""),
                  "title": (re.search(r"<title[^>]*>(.*?)</title>", txt, re.S | re.I) or [None, ""])[1].strip()[:120],
                  "gen": [g for g, rx in GENERATORS.items() if re.search(rx, txt, re.I)]}
        except Exception as e:
            r0 = {"error": f"{type(e).__name__}: {str(e)[:120]}"}
            res[base] = r0
            continue
        hits = {}
        root = r0["final"].rstrip("/")
        for suf in SUFFIXES:
            try:
                rr = S.get(root + suf, timeout=15, allow_redirects=True)
                ct = rr.headers.get("content-type", "")
                if rr.status_code == 200 and ("json" in ct or "xml" in ct or "rss" in ct or "atom" in ct):
                    body = rr.text
                    info = {"ct": ct[:40], "len": len(body), "head": re.sub(r"\s+", " ", body[:400])}
                    if "json" in ct:
                        try:
                            j = rr.json()
                            info["keys"] = list(j.keys())[:15] if isinstance(j, dict) else f"list[{len(j)}]"
                            comps = (j.get("components") if isinstance(j, dict) else None) or []
                            if isinstance(comps, list):
                                info["components"] = [c.get("name") for c in comps if isinstance(c, dict)][:120]
                        except Exception:
                            pass
                    hits[suf] = info
            except Exception:
                pass
        r0["api"] = hits
        res[base] = r0
    return name, res

with cf.ThreadPoolExecutor(12) as ex:
    out = dict(f.result() for f in [ex.submit(probe, k, v) for k, v in CANDIDATES.items()])
json.dump(out, open("probe/results-vps.json", "w"), ensure_ascii=False, indent=1)
print("ok")
