"""Sondeo: carga de la web y de cada recurso desde fuera de la red de casa."""
import json, re, requests
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"}
out = {}
base = "https://pulsoit.galgo-node.win/"
r = requests.get(base, headers=UA, timeout=20)
out["index"] = {"code": r.status_code, "len": len(r.text), "title": (re.search(r"<title>(.*?)</title>", r.text) or [None, ""])[1],
                "challenge": "Just a moment" in r.text, "cf-mitigated": r.headers.get("cf-mitigated"), "server": r.headers.get("server")}
assets = re.findall(r'(?:src|href)="((?:app\.js|styles\.css|icon\.svg|manifest\.webmanifest)[^"]*)"', r.text)
out["assets"] = {}
for a in assets + ["data.json"]:
    x = requests.get(base + a, headers=UA, timeout=20)
    out["assets"][a] = {"code": x.status_code, "ct": x.headers.get("content-type"), "len": len(x.content),
                        "cache": x.headers.get("cache-control"), "challenge": b"Just a moment" in x.content[:3000]}
x = requests.get("http://pulsoit.galgo-node.win/", headers=UA, timeout=20, allow_redirects=False)
out["http"] = {"code": x.status_code, "location": x.headers.get("location"), "len": len(x.text)}
try:
    j = requests.get(base + "data.json", headers=UA, timeout=20).json()
    out["data"] = {"generated_at": j.get("generated_at"), "cloud": len(j.get("cloud", [])), "alerts": len(j.get("alerts", []))}
except Exception as e:
    out["data"] = f"error: {e}"
json.dump(out, open("probe/results-outside.json", "w"), ensure_ascii=False, indent=1)
