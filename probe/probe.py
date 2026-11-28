"""Sondeo: acceso HTTPS a pulsoit.galgo-node.win desde fuera."""
import json, socket, ssl, subprocess
import requests
host = "pulsoit.galgo-node.win"
out = {}
try:
    out["dns"] = sorted({a[4][0] for a in socket.getaddrinfo(host, 443)})
except Exception as e:
    out["dns"] = f"error: {e}"
try:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        c = t.getpeercert()
        out["cert"] = {"subject": c.get("subject"), "san": c.get("subjectAltName"), "issuer": c.get("issuer"), "notAfter": c.get("notAfter")}
except Exception as e:
    out["cert"] = f"error: {type(e).__name__}: {e}"
for u in [f"https://{host}/", f"https://{host}/estado/ionos/", f"https://{host}/sitemap.xml", "https://pulso-it.pages.dev/"]:
    try:
        r = requests.get(u, timeout=20)
        out[u] = {"code": r.status_code, "title": (r.text.split("<title>")[1].split("</title>")[0] if "<title>" in r.text else r.text[:80]),
                  "x-robots": r.headers.get("x-robots-tag"), "server": r.headers.get("server"), "cf-ray": r.headers.get("cf-ray")}
    except Exception as e:
        out[u] = f"error: {type(e).__name__}: {str(e)[:200]}"
out["dig"] = subprocess.run(["dig", "+short", host, "@1.1.1.1"], capture_output=True, text=True).stdout
json.dump(out, open("probe/results-domain.json", "w"), ensure_ascii=False, indent=1, default=str)
