"""Sondeo de páginas de estado candidatas (rama temporal, se borra tras usarla)."""
import json, re, time, concurrent.futures as cf
import requests
S = requests.Session()
S.headers["User-Agent"] = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"

# Atlassian Statuspage: se prueba /api/v2/summary.json
SP = {
 "ovh-public-cloud": "https://public-cloud.status-ovhcloud.com",
 "ovh-web-cloud": "https://web-cloud.status-ovhcloud.com",
 "ovh-baremetal": "https://bare-metal-servers.status-ovhcloud.com",
 "ovh-network": "https://network.status-ovhcloud.com",
 "ovh-status": "https://status.ovhcloud.com",
 "ionos-es": "https://status.ionos.es", "ionos-com": "https://status.ionos.com", "ionos-cloud": "https://status.ionos.cloud",
 "plesk": "https://status.plesk.com", "cpanel": "https://status.cpanel.net",
 "dinahosting": "https://status.dinahosting.com", "arsys": "https://status.arsys.es", "acens": "https://status.acens.com",
 "teamviewer": "https://status.teamviewer.com", "anydesk": "https://status.anydesk.com",
 "connectwise": "https://status.connectwise.com", "screenconnect": "https://status.screenconnect.com",
 "ninjaone": "https://status.ninjaone.com", "ninjarmm": "https://status.ninjarmm.com", "rustdesk": "https://status.rustdesk.com",
 "sentinelone": "https://status.sentinelone.com", "crowdstrike": "https://status.crowdstrike.com",
 "bitdefender": "https://status.gravityzone.bitdefender.com", "bitdefender2": "https://status.bitdefender.com",
 "eset": "https://status.eset.com", "kaspersky": "https://status.kaspersky.com",
 "sophos": "https://status.sophos.com", "watchguard": "https://status.watchguard.com",
 "paloalto": "https://status.paloaltonetworks.com", "sonicwall": "https://status.sonicwall.com",
 "fortinet": "https://status.fortinet.com", "forticloud": "https://status.forticloud.com",
 "meraki": "https://status.meraki.net", "aruba": "https://status.arubanetworks.com", "aruba-central": "https://status.central.arubanetworks.com",
 "ubiquiti": "https://status.ui.com", "tplink-omada": "https://status.omada.tplinkcloud.com",
 "netgate": "https://status.netgate.com", "redsys": "https://status.redsys.es",
 "cloudflare": "https://www.cloudflarestatus.com",
}
# Otros formatos / páginas
RAW = {
 "gws-products": "https://www.google.com/appsstatus/dashboard/products.json",
 "gws-incidents": "https://www.google.com/appsstatus/dashboard/incidents.json",
 "gcp-incidents": "https://status.cloud.google.com/incidents.json",
 "gcp-products": "https://status.cloud.google.com/products.json",
 "gcp-feed": "https://status.cloud.google.com/en/feed.atom",
 "m365-public-1": "https://status.cloud.microsoft/api/posts/m365Consumer",
 "m365-public-2": "https://status.cloud.microsoft/api/posts/m365Enterprise",
 "m365-public-3": "https://status.cloud.microsoft/",
 "m365-public-4": "https://portal.office.com/api/servicestatus/index",
 "azure-rss": "https://rssfeed.azure.status.microsoft/en-us/status/feed/",
 "aws-rss": "https://status.aws.amazon.com/rss/all.rss",
 "aws-events": "https://health.aws.amazon.com/public/currentevents",
 "ovh-travaux": "https://www.status-ovhcloud.com/",
 "ionos-web": "https://www.ionos.es/ayuda/estado-del-sistema/",
 "dinahosting-web": "https://dinahosting.com/estado-servicios",
 "arsys-web": "https://www.arsys.es/estado",
 # Administración y pasarelas (para comprobación HTTP)
 "aeat-www1": "https://www1.agenciatributaria.gob.es/",
 "aeat-sii": "https://www1.agenciatributaria.gob.es/wlpl/SSII-FACT/ws/fe/SiiFactFEV1SOAP",
 "aeat-verifactu": "https://www1.agenciatributaria.gob.es/wlpl/TIKE-CONT/ws/SistemaFacturacion/VerifactuSOAP",
 "aeat-www2": "https://www2.agenciatributaria.gob.es/",
 "segsocial-w2": "https://w2.seg-social.es/",
 "segsocial-red": "https://www.seg-social.es/wps/portal/wss/internet/Empresarios/Afiliacion/SistemaRED",
 "siltra": "https://sp.seg-social.es/",
 "fnmt-ocsp": "http://ocspfnmtrcmca.cert.fnmt.es/ocspfnmtrcmca/OcspResponder",
 "fnmt-ocsp-usu": "http://ocspusu.cert.fnmt.es/ocspusu/OcspResponder",
 "fnmt-crl": "http://www.cert.fnmt.es/crlsacc/",
 "redsara": "https://www.redsara.es/",
 "redsara-pae": "https://administracionelectronica.gob.es/",
 "redsys-sis": "https://sis.redsys.es/sis/realizarPago",
 "redsys-root": "https://sis.redsys.es/",
 "redsys-canales": "https://canales.redsys.es/",
 "bizum": "https://bizum.es/",
 "teams": "https://teams.microsoft.com/",
 "sharepoint": "https://www.office.com/",
 "onedrive": "https://onedrive.live.com/",
 "gws-admin": "https://admin.google.com/",
 "classroom": "https://classroom.google.com/",
 "ionos-login": "https://login.ionos.es/",
 "dinahosting-panel": "https://panel.dinahosting.com/",
 "arsys-panel": "https://panel.arsys.es/",
 "acens-web": "https://www.acens.com/",
 "ovh-manager": "https://www.ovh.com/manager/",
}

def get(url):
    t = time.monotonic()
    try:
        r = S.get(url, timeout=25, allow_redirects=True)
        return {"code": r.status_code, "ms": int((time.monotonic()-t)*1000), "final": r.url,
                "ctype": r.headers.get("content-type", ""), "len": len(r.content), "body": r.content}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:200]}"}

def sp(name, base):
    r = get(base.rstrip("/") + "/api/v2/summary.json")
    body = r.pop("body", b"")
    if r.get("code") == 200:
        try:
            d = json.loads(body)
            comps = d.get("components", [])
            groups = {c["id"]: c["name"] for c in comps if c.get("group")}
            r["page"] = d.get("page", {}).get("name")
            r["indicator"] = d.get("status", {}).get("indicator")
            r["n_components"] = len(comps)
            r["groups"] = list(groups.values())[:80]
            # Componentes que no parecen datacenters (ciudad - (IATA))
            r["components"] = [f'{groups.get(c.get("group_id"), "")} > {c["name"]} [{c["status"]}]'
                               for c in comps if not c.get("group") and not re.search(r"\(\w{3}\)\s*$", c["name"])][:250]
            r["spain_dc"] = [c["name"] + " [" + c["status"] + "]" for c in comps if re.search(r"Madrid|Barcelona|Spain|España", c["name"])]
            r["incidents"] = [i.get("name") for i in d.get("incidents", [])]
        except Exception as e:
            r["parse_error"] = str(e)[:200]; r["head"] = body[:300].decode("utf-8", "replace")
    else:
        r["head"] = body[:200].decode("utf-8", "replace")
    return name, r

def raw(name, url):
    r = get(url)
    body = r.pop("body", b"")
    try:
        txt = body.decode("utf-8")
    except UnicodeDecodeError:
        txt = body.decode("utf-16", "replace") if body[:2] in (b"\xff\xfe", b"\xfe\xff") else body.decode("latin-1")
    r["head"] = re.sub(r"\s+", " ", txt[:1500])
    if name in ("gws-products", "gcp-products"):
        try:
            d = json.loads(txt); prods = d.get("products", d)
            r["titles"] = [p.get("title") for p in prods][:200]
        except Exception as e: r["parse_error"] = str(e)[:100]
    if name == "gcp-incidents":
        try:
            d = json.loads(txt); r["n"] = len(d); r["keys"] = list(d[0].keys()) if d else []
            r["sample"] = {k: d[0].get(k) for k in ("service_name","severity","status_impact","begin","end","currently_affected_locations","previously_affected_locations","uri","affected_products")} if d else None
        except Exception as e: r["parse_error"] = str(e)[:100]
    return name, r

with cf.ThreadPoolExecutor(16) as ex:
    futs = [ex.submit(sp, k, v) for k, v in SP.items()] + [ex.submit(raw, k, v) for k, v in RAW.items()]
    out = dict(f.result() for f in futs)
json.dump(out, open("probe/results.json", "w"), ensure_ascii=False, indent=1, sort_keys=True)
print("ok", len(out))
