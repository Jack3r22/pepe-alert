"""Sondeo: cabeceras de caché de la portada y de los recursos tras el arreglo."""
import json, re, requests
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36"}
b = "https://pulsoit.galgo-node.win/"
r = requests.get(b, headers=UA, timeout=20)
out = {"/": r.headers.get("cache-control"), "assets": re.findall(r'(?:src|href)="((?:app\.js|styles\.css)[^"]*)"', r.text)}
for p in ["estado/dgt/", "data.json"] + out["assets"]:
    out[p] = requests.get(b + p, headers=UA, timeout=20).headers.get("cache-control")
json.dump(out, open("probe/results-cache.json", "w"), indent=1)
