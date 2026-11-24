#!/usr/bin/env python3
"""
Motor de datos del Panel SysAdmin.

Consulta fuentes públicas (RSS de CERTs, catálogo KEV de CISA, páginas de
estado de proveedores cloud y comprobaciones HTTP de servicios clave) y genera
un único fichero estático: public/data.json.

Diseño:
  * Sin base de datos: el estado anterior se lee del propio data.json.
  * Tolerante a fallos: si una fuente falla, se registra en "sources" y el
    resto del panel sigue funcionando. Solo se aborta si fallan TODAS.
  * Pocos commits: el fichero solo se reescribe si cambia algo relevante
    (huella SHA-256 sin campos volátiles) o si pasa HEARTBEAT_HOURS sin
    escribir (latido para saber que la automatización sigue viva).

Uso:
  python scripts/update_data.py            # ejecución normal
  python scripts/update_data.py --force    # escribe aunque no haya cambios
  python scripts/update_data.py --output /tmp/data.json
"""
from __future__ import annotations

import argparse
import email.utils
import hashlib
import html
import json
import logging
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import requests

# ═════════════════════════════════════════════════════════════════════════════
#  CONFIGURACIÓN  (lo normal es tocar solo esta sección)
# ═════════════════════════════════════════════════════════════════════════════

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "public" / "data.json"

SCHEMA_VERSION = 1
HTTP_TIMEOUT = 15            # segundos por petición
FEED_TIMEOUT = 45            # los RSS de INCIBE-CERT pueden tardar bastante en generarse
SLOW_MS = 3000               # por encima -> "degradado"
HEARTBEAT_HOURS = 6          # reescribir aunque no haya cambios cada N horas
ALERT_MAX_AGE_DAYS = 30      # antigüedad máxima de alertas mostradas
MAX_ALERTS = 200
KEV_MAX_AGE_DAYS = 30
USER_AGENT = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"

# Fuentes RSS/Atom de avisos de seguridad.
#   default_severity: severidad si no se puede deducir del contenido.
SECURITY_FEEDS: list[dict[str, str]] = [
    {
        "id": "incibe-cert",
        "name": "INCIBE-CERT · Avisos técnicos",
        "url": "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed",
        "default_severity": "medium",
    },
    {
        "id": "incibe-empresas",
        "name": "INCIBE · Avisos para empresas",
        "url": "https://www.incibe.es/empresas/avisos/feed",
        "default_severity": "high",
    },
    # CCN-CERT bloquea (HTTP 403) las IPs de GitHub Actions. Descoméntalo si
    # ejecutas el script desde una IP española (p. ej. un runner self-hosted).
    # {
    #     "id": "ccn-cert",
    #     "name": "CCN-CERT · Alertas",
    #     "url": "https://www.ccn-cert.cni.es/es/seguridad-al-dia/alertas-ccn-cert.feed?type=rss",
    #     "default_severity": "high",
    # },
]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Fabricantes/productos habituales en pymes españolas. Si una alerta los
# menciona, se marca como "relevante pyme" y se etiqueta.
PYME_KEYWORDS: dict[str, str] = {
    # clave (regex, minúsculas) -> etiqueta mostrada
    r"\bmicrosoft\b|\bwindows\b": "Microsoft",
    r"\bexchange\b": "Exchange",
    r"\bsharepoint\b": "SharePoint",
    r"\boutlook\b|\boffice\b|\b365\b": "Office/M365",
    r"\bfortinet\b|\bforti(os|gate|client|web|manager|analyzer|proxy|switch)\b": "Fortinet",
    r"\bsonicwall\b": "SonicWall",
    r"\bcisco\b": "Cisco",
    r"\bvmware\b|\besxi\b|\bvcenter\b": "VMware",
    r"\bcitrix\b|\bnetscaler\b": "Citrix",
    r"\bivanti\b": "Ivanti",
    r"\bpalo alto\b|\bpan-os\b|\bglobalprotect\b": "Palo Alto",
    r"\bsynology\b": "Synology",
    r"\bqnap\b": "QNAP",
    r"\bveeam\b": "Veeam",
    r"\bzyxel\b": "Zyxel",
    r"\bsophos\b": "Sophos",
    r"\bwatchguard\b": "WatchGuard",
    r"\bmikrotik\b|\brouteros\b": "MikroTik",
    r"\bubiquiti\b|\bunifi\b": "Ubiquiti",
    r"\bproxmox\b": "Proxmox",
    r"\bwordpress\b": "WordPress",
    r"\bprestashop\b": "PrestaShop",
    r"\bapache\b|\btomcat\b": "Apache",
    r"\bnginx\b": "nginx",
    r"\bopenssh\b|\bopenssl\b": "OpenSSH/SSL",
    r"\bchrome\b|\bchromium\b": "Chrome",
    r"\bfirefox\b|\bmozilla\b": "Firefox",
    r"\bedge\b": "Edge",
    r"\badobe\b|\bacrobat\b": "Adobe",
    r"\bapple\b|\biphone\b|\bipados\b|\bmacos\b|\bsafari\b": "Apple",
    r"\bandroid\b": "Android",
    r"\blinux kernel\b|\bkernel de linux\b": "Linux",
    r"\bteamviewer\b|\banydesk\b|\bscreenconnect\b|\bconnectwise\b": "Acceso remoto",
    r"\b7-zip\b|\bwinrar\b": "Compresores",
    r"\bhp\b|\bhpe\b|\bdell\b|\blenovo\b": "Hardware",
    r"\bsage\b|\ba3\b|\bwolters kluwer\b|\bholded\b": "ERP",
    r"\bphishing\b|\bsuplantaci[oó]n\b|\bfraude\b|\bransomware\b": "Fraude/Phishing",
}

# Proveedores con API pública de Atlassian Statuspage (/api/v2/summary.json).
STATUSPAGE_PROVIDERS: list[dict[str, str]] = [
    {"id": "github", "name": "GitHub", "base": "https://www.githubstatus.com"},
    {"id": "cloudflare", "name": "Cloudflare", "base": "https://www.cloudflarestatus.com"},
    {"id": "atlassian", "name": "Atlassian (Jira/Confluence)", "base": "https://status.atlassian.com"},
    {"id": "zoom", "name": "Zoom", "base": "https://status.zoom.us"},
    {"id": "dropbox", "name": "Dropbox", "base": "https://status.dropbox.com"},
    {"id": "digitalocean", "name": "DigitalOcean", "base": "https://status.digitalocean.com"},
    {"id": "docker", "name": "Docker Hub", "base": "https://www.dockerstatus.com"},
]

GOOGLE_WORKSPACE_URL = "https://www.google.com/appsstatus/dashboard/incidents.json"
SLACK_URL = "https://slack-status.com/api/v2.0.0/current"
AZURE_RSS_URL = "https://rssfeed.azure.status.microsoft/en-us/status/feed/"
AWS_RSS_URL = "https://status.aws.amazon.com/rss/all.rss"
# Regiones AWS que interesan (España, Irlanda, París, Frankfurt). Los avisos de
# servicios globales (sin región) se incluyen siempre.
AWS_REGIONS = {"eu-south-2", "eu-west-1", "eu-west-3", "eu-central-1"}
AWS_ACTIVE_WINDOW_HOURS = 12

# Comprobaciones HTTP. Se considera "caído" solo tras 2 intentos fallidos.
HTTP_CHECKS: list[dict[str, str]] = [
    # Administración Pública
    {"id": "aeat", "name": "AEAT · Sede electrónica", "group": "Administración", "url": "https://sede.agenciatributaria.gob.es/"},
    {"id": "seg-social", "name": "Seguridad Social · Sede", "group": "Administración", "url": "https://sede.seg-social.gob.es/"},
    {"id": "sepe", "name": "SEPE · Sede", "group": "Administración", "url": "https://sede.sepe.gob.es/"},
    {"id": "clave", "name": "Cl@ve", "group": "Administración", "url": "https://clave.gob.es/"},
    {"id": "fnmt", "name": "FNMT · Certificados", "group": "Administración", "url": "https://www.sede.fnmt.gob.es/"},
    {"id": "dehu", "name": "DEHú · Notificaciones", "group": "Administración", "url": "https://dehu.redsara.es/"},
    {"id": "face", "name": "FACe · Facturas", "group": "Administración", "url": "https://face.gob.es/"},
    {"id": "boe", "name": "BOE", "group": "Administración", "url": "https://www.boe.es/"},
    {"id": "dgt", "name": "DGT · Sede", "group": "Administración", "url": "https://sede.dgt.gob.es/"},
    # Accesos cloud de uso diario
    {"id": "m365-login", "name": "Microsoft Entra ID (login)", "group": "Accesos cloud", "url": "https://login.microsoftonline.com/"},
    {"id": "outlook", "name": "Outlook Web", "group": "Accesos cloud", "url": "https://outlook.office.com/"},
    {"id": "google-login", "name": "Google (login)", "group": "Accesos cloud", "url": "https://accounts.google.com/"},
]
# Comprobaciones propias sin tocar código: variable de entorno EXTRA_CHECKS con
# JSON, p. ej.  [{"name":"Web corporativa","url":"https://miempresa.es","group":"Mi empresa"}]

# Microsoft 365 Service Health (OPCIONAL). Requiere registrar una app en Entra ID
# con permiso de aplicación ServiceHealth.Read.All y definir estas variables
# como *secrets* del repositorio. Si no existen, simplemente no se consulta.
M365_TENANT_ID = os.environ.get("M365_TENANT_ID", "").strip()
M365_CLIENT_ID = os.environ.get("M365_CLIENT_ID", "").strip()
M365_CLIENT_SECRET = os.environ.get("M365_CLIENT_SECRET", "").strip()

# ═════════════════════════════════════════════════════════════════════════════
#  Utilidades
# ═════════════════════════════════════════════════════════════════════════════

log = logging.getLogger("update_data")

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
STATUS_ORDER = ["major_outage", "partial_outage", "degraded", "maintenance", "unknown", "operational"]

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": USER_AGENT,
    "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
})

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
AWS_REGION_RE = re.compile(r"\b((?:us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-\d)\b")


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_date(value: str | None) -> datetime | None:
    """Acepta RFC 822 (RSS), ISO 8601 (Atom/JSON) y fechas YYYY-MM-DD."""
    if not value:
        return None
    value = value.strip()
    try:
        dt = email.utils.parsedate_to_datetime(value)
        if dt is not None:
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def clean_text(raw: str | None, limit: int = 400) -> str:
    if not raw:
        return ""
    text = html.unescape(TAG_RE.sub(" ", raw))
    text = WS_RE.sub(" ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


_INCIBE_DATE_RE = re.compile(
    r"^(?:lun|mar|mi[eé]|jue|vie|s[aá]b|dom)\w*,?\s+\d{1,2}/\d{1,2}/\d{4}\s*-\s*\d{1,2}:\d{2}\s*(?:aviso\s*)?",
    re.IGNORECASE)


def tidy_summary(text: str, title: str, limit: int = 400) -> str:
    """Quita el título repetido, la fecha y las etiquetas de sección de INCIBE."""
    if title and text.lower().startswith(title.lower()):
        text = text[len(title):].lstrip(" .:-")
    text = _INCIBE_DATE_RE.sub("", text)
    text = re.sub(r"^Recursos? [Aa]fectados?\s*", "Afecta a: ", text)
    text = re.sub(r"\s+Descripci[oó]n\s+", " — ", text)
    text = re.sub(r"\s+Soluci[oó]n\s+", " Solución: ", text)
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def short_id(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]


def safe_url(url: str | None) -> str | None:
    """Solo se publican enlaces http(s): evita javascript:, data:, etc."""
    if url and re.match(r"^https?://", url.strip(), re.IGNORECASE):
        return url.strip()
    return None


def http_get(url: str, timeout: int = HTTP_TIMEOUT, **kwargs: Any) -> requests.Response:
    resp = SESSION.get(url, timeout=timeout, **kwargs)
    resp.raise_for_status()
    return resp


def worst(statuses: list[str]) -> str:
    if not statuses:
        return "operational"
    return min(statuses, key=lambda s: STATUS_ORDER.index(s) if s in STATUS_ORDER else len(STATUS_ORDER))


# ═════════════════════════════════════════════════════════════════════════════
#  Parser RSS 2.0 / RSS 1.0 (RDF) / Atom con librería estándar
# ═════════════════════════════════════════════════════════════════════════════

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _child_text(elem: ET.Element, *names: str) -> str | None:
    for child in elem:
        if _local(child.tag) in names:
            if child.text and child.text.strip():
                return child.text.strip()
            # Atom <link href="..."/>
            if _local(child.tag) == "link" and child.get("href"):
                if child.get("rel", "alternate") == "alternate":
                    return child.get("href")
    return None


def parse_feed(content: bytes) -> list[dict[str, Any]]:
    """Devuelve una lista de {title, link, published, summary, guid}."""
    root = ET.fromstring(content)
    items = [e for e in root.iter() if _local(e.tag) in ("item", "entry")]
    out = []
    for it in items:
        out.append({
            "title": clean_text(_child_text(it, "title"), 300),
            "link": _child_text(it, "link") or _child_text(it, "guid", "id"),
            "guid": _child_text(it, "guid", "id"),
            "published": parse_date(_child_text(it, "pubdate", "published", "updated", "date", "issued")),
            "summary_raw": " ".join(filter(None, [
                _child_text(it, "description", "summary"),
                _child_text(it, "encoded", "content"),
            ])),
        })
    return out


# ═════════════════════════════════════════════════════════════════════════════
#  Clasificación de alertas
# ═════════════════════════════════════════════════════════════════════════════

_IMPORTANCE_RE = re.compile(r"importancia\D{0,25}([1-5])", re.IGNORECASE)
_CVSS_RE = re.compile(r"cvss[^0-9]{0,40}(\d{1,2}(?:[.,]\d)?)", re.IGNORECASE)
_SEV_WORD_RE = re.compile(
    r"(?:importancia|severidad|criticidad|gravedad|severity)\s*[:\-]?\s*(?:\d\s*-\s*)?"
    r"(cr[ií]tica|critical|alta|high|media|medium|baja|low)",
    re.IGNORECASE,
)
_WORD_MAP = {"critica": "critical", "crítica": "critical", "critical": "critical",
             "alta": "high", "high": "high", "media": "medium", "medium": "medium",
             "baja": "low", "low": "low"}


def detect_severity(text: str, default: str) -> str:
    if m := _IMPORTANCE_RE.search(text):
        return {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}[int(m.group(1))]
    if m := _SEV_WORD_RE.search(text):
        return _WORD_MAP.get(m.group(1).lower(), default)
    scores = []
    for m in _CVSS_RE.finditer(text):
        try:
            v = float(m.group(1).replace(",", "."))
            if 0 <= v <= 10:
                scores.append(v)
        except ValueError:
            pass
    if scores:
        top = max(scores)
        return "critical" if top >= 9 else "high" if top >= 7 else "medium" if top >= 4 else "low"
    if re.search(r"\b(vulnerabilidad(?:es)? cr[ií]ticas?|severidad cr[ií]tica|critical (?:severity|vulnerabilit(?:y|ies))"
                 r"|0-?day|zero-day|d[ií]a cero|explotad[ao]s? activamente|actively exploited)\b", text, re.I):
        return "critical"
    return default


def detect_tags(text: str) -> list[str]:
    low = text.lower()
    return sorted({label for pattern, label in PYME_KEYWORDS.items() if re.search(pattern, low)})


def build_alert(source: dict[str, str], *, title: str, url: str | None, published: datetime | None,
                summary: str, severity: str, extra_tags: list[str] | None = None,
                cves: list[str] | None = None, kev: bool = False, ransomware: bool = False,
                uid: str | None = None) -> dict[str, Any]:
    text = f"{title} {summary}"
    vendor_tags = detect_tags(text)
    tags = sorted(set(vendor_tags) | set(extra_tags or []))
    found_cves = cves if cves is not None else sorted({c.upper() for c in CVE_RE.findall(text)})
    return {
        "id": f"{source['id']}:{uid or short_id(url or '', title)}",
        "source_id": source["id"],
        "source": source["name"],
        "title": title or "(sin título)",
        "url": safe_url(url),
        "published": iso(published),
        "severity": severity,
        "summary": summary,
        "cves": found_cves[:10],
        "tags": tags,
        "pyme": bool(vendor_tags),
        "kev": kev,
        "ransomware": ransomware,
    }


# ═════════════════════════════════════════════════════════════════════════════
#  Colectores
# ═════════════════════════════════════════════════════════════════════════════

def collect_feed(source: dict[str, str]) -> list[dict[str, Any]]:
    headers = {"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"}
    try:
        resp = http_get(source["url"], headers=headers, timeout=FEED_TIMEOUT)
    except requests.exceptions.Timeout:
        time.sleep(5)
        resp = http_get(source["url"], headers=headers, timeout=FEED_TIMEOUT)
    alerts = []
    for it in parse_feed(resp.content):
        summary = tidy_summary(clean_text(it["summary_raw"], 1200), it["title"])
        full = f"{it['title']} {clean_text(it['summary_raw'], 5000)}"
        alerts.append(build_alert(
            source,
            title=it["title"],
            url=it["link"],
            published=it["published"],
            summary=summary,
            severity=detect_severity(full, source.get("default_severity", "medium")),
            uid=short_id(it["guid"] or it["link"] or it["title"]),
        ))
    return alerts


def collect_kev() -> list[dict[str, Any]]:
    source = {"id": "cisa-kev", "name": "CISA KEV · Explotadas activamente"}
    data = http_get(KEV_URL).json()
    cutoff = now_utc() - timedelta(days=KEV_MAX_AGE_DAYS)
    alerts = []
    for v in data.get("vulnerabilities", []):
        added = parse_date(v.get("dateAdded"))
        if not added or added < cutoff:
            continue
        cve = (v.get("cveID") or "").upper()
        vendor, product = v.get("vendorProject", ""), v.get("product", "")
        ransomware = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        summary = clean_text(v.get("shortDescription"))
        if v.get("requiredAction"):
            summary = clean_text(f"{summary} Acción requerida: {v['requiredAction']}")
        title = f"{vendor} {product}: {v.get('vulnerabilityName', cve)}".strip()
        relevant = ransomware or bool(detect_tags(f"{vendor} {product} {title}"))
        alerts.append(build_alert(
            source,
            title=title,
            url=f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else None,
            published=added,
            summary=summary,
            severity="critical" if relevant else "high",
            extra_tags=["Explotada"] + (["Ransomware"] if ransomware else []),
            cves=[cve] if cve else [],
            kev=True,
            ransomware=ransomware,
            uid=cve or None,
        ))
    return alerts


_SP_INDICATOR = {"none": "operational", "minor": "degraded", "major": "partial_outage",
                 "critical": "major_outage", "maintenance": "maintenance"}
_SP_IMPACT = {"none": "degraded", "minor": "degraded", "major": "partial_outage",
              "critical": "major_outage", "maintenance": "maintenance"}


def collect_statuspage(p: dict[str, str]) -> dict[str, Any]:
    data = http_get(f"{p['base'].rstrip('/')}/api/v2/summary.json").json()
    status = _SP_INDICATOR.get(data.get("status", {}).get("indicator", ""), "unknown")
    incidents = [{
        "title": clean_text(i.get("name"), 200),
        "status": i.get("status"),
        "impact": _SP_IMPACT.get(i.get("impact", ""), "degraded"),
        "url": safe_url(i.get("shortlink")) or p["base"],
    } for i in data.get("incidents", [])]
    for m in data.get("scheduled_maintenances", []):
        if m.get("status") in ("in_progress", "verifying"):
            incidents.append({"title": clean_text(m.get("name"), 200), "status": "mantenimiento",
                              "impact": "maintenance", "url": safe_url(m.get("shortlink")) or p["base"]})
            if status == "operational":
                status = "maintenance"
    affected = [c.get("name") for c in data.get("components", [])
                if not c.get("group") and c.get("status") not in (None, "operational")][:6]
    return {"id": p["id"], "name": p["name"], "url": p["base"], "status": status,
            "description": data.get("status", {}).get("description", ""),
            "affected": affected, "incidents": incidents[:5]}


def collect_google_workspace() -> dict[str, Any]:
    data = http_get(GOOGLE_WORKSPACE_URL).json()
    impact_map = {"SERVICE_OUTAGE": "major_outage", "SERVICE_DISRUPTION": "partial_outage",
                  "SERVICE_INFORMATION": "degraded"}
    incidents = []
    for inc in data:
        if inc.get("end"):
            continue
        impact = impact_map.get(inc.get("status_impact", ""), "degraded")
        incidents.append({
            "title": clean_text(f"{inc.get('service_name', '')}: {inc.get('external_desc', '')}", 200),
            "status": (inc.get("most_recent_update") or {}).get("status", "").lower() or "abierto",
            "impact": impact,
            "url": f"https://www.google.com/appsstatus/dashboard/{inc.get('uri', '')}",
        })
    return {"id": "google-workspace", "name": "Google Workspace",
            "url": "https://www.google.com/appsstatus/dashboard/",
            "status": worst([i["impact"] for i in incidents]),
            "description": f"{len(incidents)} incidencia(s) abierta(s)" if incidents else "Todos los servicios operativos",
            "affected": [], "incidents": incidents[:5]}


def collect_slack() -> dict[str, Any]:
    data = http_get(SLACK_URL).json()
    impact_map = {"outage": "major_outage", "incident": "partial_outage", "notice": "degraded"}
    incidents = [{
        "title": clean_text(i.get("title"), 200),
        "status": i.get("status", ""),
        "impact": impact_map.get(i.get("type", ""), "degraded"),
        "url": safe_url(i.get("url")) or "https://slack-status.com",
    } for i in data.get("active_incidents", [])]
    return {"id": "slack", "name": "Slack", "url": "https://slack-status.com",
            "status": worst([i["impact"] for i in incidents]),
            "description": "Incidencias activas" if incidents else "Todos los servicios operativos",
            "affected": [], "incidents": incidents[:5]}


def collect_azure() -> dict[str, Any]:
    # El feed de Azure solo contiene incidencias activas: vacío = todo OK.
    items = parse_feed(http_get(AZURE_RSS_URL).content)
    incidents = [{"title": i["title"], "status": "activa", "impact": "partial_outage",
                  "url": safe_url(i["link"]) or "https://azure.status.microsoft"} for i in items]
    return {"id": "azure", "name": "Microsoft Azure", "url": "https://azure.status.microsoft/es-es/status",
            "status": worst([i["impact"] for i in incidents]),
            "description": "Incidencias activas" if incidents else "Sin incidencias publicadas",
            "affected": [], "incidents": incidents[:5]}


def collect_aws() -> dict[str, Any]:
    items = parse_feed(http_get(AWS_RSS_URL).content)
    cutoff = now_utc() - timedelta(hours=AWS_ACTIVE_WINDOW_HOURS)
    incidents = []
    for i in items:
        if not i["published"] or i["published"] < cutoff:
            continue
        text = f"{i['title']} {i['guid'] or ''}"
        region = AWS_REGION_RE.search(text)
        if region and region.group(1) not in AWS_REGIONS:
            continue
        if re.search(r"resolved|operating normally", i["title"], re.I):
            continue
        incidents.append({"title": i["title"], "status": "activa", "impact": "degraded",
                          "url": "https://health.aws.amazon.com/health/status"})
    return {"id": "aws", "name": "AWS (regiones UE)", "url": "https://health.aws.amazon.com/health/status",
            "status": worst([i["impact"] for i in incidents]),
            "description": "Avisos recientes en regiones UE" if incidents else "Sin avisos recientes en regiones UE",
            "affected": [], "incidents": incidents[:5]}


def collect_m365() -> dict[str, Any]:
    token = SESSION.post(
        f"https://login.microsoftonline.com/{M365_TENANT_ID}/oauth2/v2.0/token",
        data={"client_id": M365_CLIENT_ID, "client_secret": M365_CLIENT_SECRET,
              "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"},
        timeout=HTTP_TIMEOUT,
    )
    token.raise_for_status()
    resp = http_get(
        "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/issues",
        params={"$filter": "isResolved eq false", "$top": "50"},
        headers={"Authorization": f"Bearer {token.json()['access_token']}"},
    )
    incidents = []
    for i in resp.json().get("value", []):
        impact = "partial_outage" if i.get("classification") == "incident" else "degraded"
        incidents.append({"title": clean_text(f"[{i.get('id', '')}] {i.get('service', '')}: {i.get('title', '')}", 200),
                          "status": i.get("status", ""), "impact": impact,
                          "url": "https://admin.microsoft.com/#/servicehealth"})
    incidents.sort(key=lambda x: STATUS_ORDER.index(x["impact"]))
    return {"id": "m365", "name": "Microsoft 365 (tu tenant)", "url": "https://admin.microsoft.com/#/servicehealth",
            "status": worst([i["impact"] for i in incidents]),
            "description": f"{len(incidents)} aviso(s) sin resolver" if incidents else "Sin avisos abiertos",
            "affected": [], "incidents": incidents[:8]}


def run_http_check(check: dict[str, str], previous: dict[str, Any] | None) -> dict[str, Any]:
    status, code, latency, detail = "major_outage", None, None, ""
    for attempt in (1, 2):
        t0 = time.monotonic()
        try:
            with SESSION.get(check["url"], timeout=HTTP_TIMEOUT, allow_redirects=True, stream=True) as r:
                latency = int((time.monotonic() - t0) * 1000)
                code = r.status_code
            if code >= 500:
                status, detail = "major_outage", f"HTTP {code}"
            elif code >= 400:
                status, detail = "degraded", f"HTTP {code} (responde, pero rechaza la petición: posible WAF/geobloqueo)"
            elif latency > SLOW_MS:
                status, detail = "degraded", f"Respuesta lenta ({latency} ms)"
            else:
                status, detail = "operational", ""
        except requests.exceptions.SSLError as exc:
            status, detail = "major_outage", f"Error TLS: {type(exc).__name__}"
        except requests.exceptions.Timeout:
            status, detail = "major_outage", f"Timeout (> {HTTP_TIMEOUT} s)"
        except requests.exceptions.RequestException as exc:
            status, detail = "major_outage", f"Sin conexión: {type(exc).__name__}"
        if status != "major_outage":
            break
        if attempt == 1:
            time.sleep(3)

    since = iso(now_utc())
    if previous and previous.get("status") == status and previous.get("since"):
        since = previous["since"]
    return {"id": check["id"], "name": check["name"], "group": check.get("group", "Otros"),
            "url": check["url"], "status": status, "http_code": code, "latency_ms": latency,
            "since": since, "detail": detail}


# ═════════════════════════════════════════════════════════════════════════════
#  Orquestación
# ═════════════════════════════════════════════════════════════════════════════

def load_previous(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {} if data.get("is_sample") else data
    except (OSError, ValueError):
        return {}


def load_extra_checks() -> list[dict[str, str]]:
    raw = os.environ.get("EXTRA_CHECKS", "").strip()
    if not raw:
        return []
    try:
        extra = json.loads(raw)
        out = []
        for c in extra:
            if safe_url(c.get("url")) and c.get("name"):
                out.append({"id": c.get("id") or "x-" + short_id(c["url"])[:8], "name": c["name"],
                            "group": c.get("group", "Mi empresa"), "url": c["url"]})
        return out
    except (ValueError, TypeError, AttributeError) as exc:
        log.warning("EXTRA_CHECKS no es JSON válido, se ignora: %s", exc)
        return []


def guarded(source_id: str, name: str, fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
    t0 = time.monotonic()
    try:
        result = fn()
        n = len(result) if isinstance(result, list) else len(result.get("incidents", []))
        log.info("OK    %-18s %3d elementos (%.1fs)", source_id, n, time.monotonic() - t0)
        return result, {"id": source_id, "name": name, "ok": True, "error": None}
    except Exception as exc:  # noqa: BLE001 - una fuente rota nunca debe tumbar el resto
        msg = f"{type(exc).__name__}: {str(exc)[:160]}"
        log.warning("FALLO %-18s %s", source_id, msg)
        return None, {"id": source_id, "name": name, "ok": False, "error": msg}


def fingerprint(data: dict[str, Any]) -> str:
    """Huella de lo 'relevante': ignora marcas de tiempo y latencias."""
    stable = {k: v for k, v in data.items() if k not in ("generated_at", "fingerprint")}
    stable["checks"] = [{k: v for k, v in c.items() if k != "latency_ms"} for c in data["checks"]]
    return hashlib.sha256(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def build(previous: dict[str, Any]) -> dict[str, Any]:
    prev_checks = {c["id"]: c for c in previous.get("checks", [])}
    checks_cfg = HTTP_CHECKS + load_extra_checks()

    cloud_jobs: list[tuple[str, str, Callable[[], Any]]] = [
        (p["id"], f"Estado {p['name']}", (lambda p=p: collect_statuspage(p))) for p in STATUSPAGE_PROVIDERS
    ] + [
        ("google-workspace", "Estado Google Workspace", collect_google_workspace),
        ("slack", "Estado Slack", collect_slack),
        ("azure", "Estado Azure", collect_azure),
        ("aws", "Estado AWS", collect_aws),
    ]
    if M365_TENANT_ID and M365_CLIENT_ID and M365_CLIENT_SECRET:
        cloud_jobs.insert(0, ("m365", "Microsoft 365 Service Health", collect_m365))

    with ThreadPoolExecutor(max_workers=16) as pool:
        feed_f = [(s, pool.submit(guarded, s["id"], s["name"], lambda s=s: collect_feed(s))) for s in SECURITY_FEEDS]
        kev_f = pool.submit(guarded, "cisa-kev", "CISA KEV", collect_kev)
        cloud_f = [(jid, name, pool.submit(guarded, jid, name, fn)) for jid, name, fn in cloud_jobs]
        check_f = [pool.submit(run_http_check, c, prev_checks.get(c["id"])) for c in checks_cfg]

        sources, alerts, cloud = [], [], []
        for _, fut in feed_f + [(None, kev_f)]:
            result, src = fut.result()
            sources.append(src)
            alerts.extend(result or [])
        for jid, name, fut in cloud_f:
            result, src = fut.result()
            sources.append(src)
            cloud.append(result or {"id": jid, "name": name.replace("Estado ", ""), "url": None,
                                    "status": "unknown", "description": "No se pudo consultar la fuente",
                                    "affected": [], "incidents": []})
        checks = [f.result() for f in check_f]

    # Alertas: deduplicar, filtrar por antigüedad y ordenar (más recientes primero).
    cutoff = now_utc() - timedelta(days=ALERT_MAX_AGE_DAYS)
    unique: dict[str, dict[str, Any]] = {}
    for a in alerts:
        pub = parse_date(a["published"])
        if pub and pub < cutoff:
            continue
        unique.setdefault(a["id"], a)
    alerts = sorted(unique.values(), key=lambda a: a["published"] or "", reverse=True)[:MAX_ALERTS]

    # Si una fuente de alertas falla, conservamos sus alertas de la ejecución
    # anterior para que el panel no "pierda" avisos por un fallo puntual.
    failed = {s["id"] for s in sources if not s["ok"]}
    if failed:
        kept = [a for a in previous.get("alerts", []) if a.get("source_id") in failed
                and (parse_date(a.get("published")) or now_utc()) >= cutoff]
        alerts = sorted(alerts + kept, key=lambda a: a["published"] or "", reverse=True)[:MAX_ALERTS]

    now = now_utc()
    def crit_since(hours: int) -> int:
        lim = now - timedelta(hours=hours)
        return sum(1 for a in alerts if a["severity"] == "critical"
                   and (parse_date(a["published"]) or now) >= lim)

    all_status = [c["status"] for c in cloud] + [c["status"] for c in checks]
    summary = {
        "overall": worst([s for s in all_status if s != "unknown"]),
        "alerts_total": len(alerts),
        "alerts_critical_24h": crit_since(24),
        "alerts_critical_7d": crit_since(24 * 7),
        "kev_7d": sum(1 for a in alerts if a["kev"] and (parse_date(a["published"]) or now) >= now - timedelta(days=7)),
        "services_down": sum(1 for s in all_status if s in ("major_outage", "partial_outage")),
        "services_degraded": sum(1 for s in all_status if s in ("degraded", "maintenance")),
        "services_total": len(all_status),
        "sources_failed": len(failed),
        "sources_total": len(sources),
    }

    cloud.sort(key=lambda c: (STATUS_ORDER.index(c["status"]), c["name"].lower()))
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso(now),
        "heartbeat_hours": HEARTBEAT_HOURS,
        "is_sample": False,
        "summary": summary,
        "alerts": alerts,
        "cloud": cloud,
        "checks": checks,
        "sources": sources,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera public/data.json para el Panel SysAdmin")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--force", action="store_true", help="escribir aunque no haya cambios")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")

    previous = load_previous(args.output)
    data = build(previous)

    if data["summary"]["sources_failed"] == data["summary"]["sources_total"]:
        log.error("Han fallado TODAS las fuentes (¿sin red?). No se sobrescribe data.json.")
        return 1

    data["fingerprint"] = fingerprint(data)
    last = parse_date(previous.get("generated_at"))
    stale = last is None or now_utc() - last >= timedelta(hours=HEARTBEAT_HOURS, minutes=-10)
    changed = data["fingerprint"] != previous.get("fingerprint")

    if not (changed or stale or args.force):
        log.info("Sin cambios relevantes: no se reescribe %s", args.output)
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    tmp.replace(args.output)  # escritura atómica
    reason = "cambios" if changed else "latido" if stale else "--force"
    log.info("Escrito %s (%s). Global: %s · alertas: %d · fuentes con error: %d",
             args.output, reason, data["summary"]["overall"], len(data["alerts"]),
             data["summary"]["sources_failed"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
