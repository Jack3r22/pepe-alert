"""Sondeo 4 VPS: Arsys, cdmon, Nominalia, Contabo y Gigas."""
import json, re
import requests
S = requests.Session()
S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"
out = {}
def grab(k, u, n=2500):
    try:
        r = S.get(u, timeout=25, allow_redirects=True)
        t = r.text
        out[k] = {"code": r.status_code, "final": r.url, "ct": r.headers.get("content-type", ""), "len": len(t),
                  "gen": re.findall(r"statuspage|instatus|betteruptime|betterstack|cachet|uptime kuma|uptimerobot|status\.io|hund|statuspal|openstatus", t, re.I)[:5],
                  "scripts": re.findall(r'<script[^>]+src="([^"]+)"', t)[:8],
                  "api": sorted(set(re.findall(r'["\'](/?api/[A-Za-z0-9_/\-.?=&]+|https?://[^"\'\s]+/api/[^"\'\s]+|[^"\'\s]+\.json)["\']', t)))[:15],
                  "items": [re.sub(r"\s+", " ", x)[:500] for x in re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", t, re.S)[:3]],
                  "head": re.sub(r"\s+", " ", re.sub(r"<script.*?</script>|<style.*?</style>", "", t, flags=re.S))[:n]}
    except Exception as e:
        out[k] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
grab("arsys", "https://www.arsys-status.es/")
for suf in ["/api/v2/summary.json", "/index.json", "/history.rss", "/rss", "/feed", "/api/v1/components"]:
    grab("arsys" + suf, "https://www.arsys-status.es" + suf, 1200)
grab("cdmon", "https://www.cdmon.com/es/status")
grab("nominalia-feed", "https://www.nominalia.com/asistencia/cat/incidencia-en-curso/feed/")
grab("nominalia", "https://www.nominalia.com/asistencia/cat/incidencia-en-curso/", 1500)
grab("contabo-rss", "https://contabo-status.com/rss")
grab("gigas", "https://status.gigas.com/")
json.dump(out, open("probe/results-vps4.json", "w"), ensure_ascii=False, indent=1, default=str)
