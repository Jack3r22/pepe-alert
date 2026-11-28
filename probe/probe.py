"""Sondeo 3: canales públicos de status.cloud.microsoft."""
import json, requests
S = requests.Session(); S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"
out = {}
for p in ["api/posts/mac", "api/feed/mac", "api/posts/azure", "api/posts/ppac", "api/feed/ppac"]:
    try:
        r = S.get("https://status.cloud.microsoft/" + p, timeout=25)
        out[p] = {"code": r.status_code, "ctype": r.headers.get("content-type"), "body": r.text[:3000]}
    except Exception as e:
        out[p] = {"error": str(e)[:200]}
json.dump(out, open("probe/results3.json", "w"), ensure_ascii=False, indent=1)
