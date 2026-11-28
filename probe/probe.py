"""Sondeo: la API de avisos por correo responde (sin crear suscripciones)."""
import json, requests
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36"}
out = {}
for base in ["https://pulso-it-cron.albaweb.workers.dev", "https://pulsoit.galgo-node.win"]:
    r = {}
    try:
        x = requests.post(f"{base}/api/subscribe", json={"email": "no-es-un-correo", "consent": True}, headers=UA, timeout=20)
        r["subscribe_invalido"] = (x.status_code, x.text[:120])
        x = requests.get(f"{base}/api/internal/subscribers", headers=UA, timeout=20)
        r["interno_sin_token"] = (x.status_code, x.text[:80])
        x = requests.post(f"{base}/api/confirm", json={"t": "inventado"}, headers=UA, timeout=20)
        r["confirm_falso"] = (x.status_code, x.text[:100])
        x = requests.get(f"{base}/privacidad/", headers=UA, timeout=20) if "galgo" in base else None
        if x is not None: r["privacidad"] = x.status_code
    except Exception as e:
        r["error"] = f"{type(e).__name__}: {e}"
    out[base] = r
json.dump(out, open("probe/results-mailapi.json", "w"), ensure_ascii=False, indent=1)
