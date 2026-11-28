"""Sondeo: el subdominio en solo DNS hacia Pages."""
import json, re, socket, ssl, subprocess, requests
host = "pulsoit.galgo-node.win"
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36", "Origin": "https://pulsoit.galgo-node.win"}
out = {"dig_pulsoit": subprocess.run(["dig", "+short", host, "@1.1.1.1"], capture_output=True, text=True).stdout.split(),
       "dig_pagesdev": subprocess.run(["dig", "+short", "pulso-it.pages.dev", "@1.1.1.1"], capture_output=True, text=True).stdout.split()}
try:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        out["cert"] = {"san": t.getpeercert().get("subjectAltName"), "issuer": dict(x[0] for x in t.getpeercert()["issuer"]).get("organizationName")}
except Exception as e:
    out["cert"] = f"error: {e}"
r = requests.get(f"https://{host}/", headers=UA, timeout=20)
out["index"] = {"code": r.status_code, "title": (re.search(r"<title>(.*?)</title>", r.text) or [0, ""])[1], "challenge": "Just a moment" in r.text,
                "api_meta": (re.search(r'name="pulso:api" content="([^"]+)"', r.text) or [0, None])[1]}
for a in re.findall(r'src="(app\.js[^"]*)"', r.text) + ["data.json"]:
    out[a] = requests.get(f"https://{host}/{a}", headers=UA, timeout=20).status_code
x = requests.post("https://pulso-it-cron.albaweb.workers.dev/api/subscribe", json={"email": "no-valido"}, headers=UA, timeout=20)
out["api"] = {"code": x.status_code, "cors": x.headers.get("access-control-allow-origin"), "body": x.text[:80]}
json.dump(out, open("probe/results-dnsonly.json", "w"), ensure_ascii=False, indent=1)
