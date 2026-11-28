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
from zoneinfo import ZoneInfo

import requests

# ═════════════════════════════════════════════════════════════════════════════
#  CONFIGURACIÓN  (lo normal es tocar solo esta sección)
# ═════════════════════════════════════════════════════════════════════════════

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "public" / "data.json"

SCHEMA_VERSION = 3
HTTP_TIMEOUT = 15            # segundos por petición
# Los RSS de INCIBE a veces tardan mucho. No se alarga más: en un repo privado
# GitHub cobra cada ejecución redondeando al minuto, y si INCIBE no responde a
# tiempo se conservan sus alertas anteriores (ver SOURCE_GRACE_RUNS).
FEED_TIMEOUT = 35
SOURCE_GRACE_RUNS = 3        # fallos seguidos antes de marcar una fuente en rojo
SLOW_MS = 3000               # por encima -> "degradado"
HTTP_CONFIRM_RUNS = 2        # fallos seguidos antes de marcar una comprobación HTTP como "Caído"
HEARTBEAT_HOURS = 6          # reescribir aunque no haya cambios cada N horas
HISTORY_DAYS = 7             # días de historial de caídas que se guardan en data.json
HISTORY_MAX_EVENTS = 600
ALERT_MAX_AGE_DAYS = 30      # antigüedad máxima de alertas mostradas
MAX_ALERTS = 200
KEV_MAX_AGE_DAYS = 30
USER_AGENT = "PanelSysAdmin/1.0 (monitorizacion pasiva; +https://github.com)"

# Fuentes RSS/Atom de avisos de seguridad.
#   default_severity: severidad si no se puede deducir del contenido.
#   min_severity:     descarta lo que quede por debajo (útil en feeds de fabricante muy activos).
#   products_re:      regex de productos a anteponer al título si este no los nombra.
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
    # Avisos de seguridad (PSIRT) de fabricantes de perímetro: solo severidad alta o crítica.
    {
        "id": "psirt-fortinet",
        "name": "Fortinet PSIRT",
        "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
        "default_severity": "medium",
        # Fortinet publica ~45 avisos el segundo martes de cada mes: solo críticos.
        # Los de severidad alta explotados llegan igualmente por CISA KEV.
        "min_severity": "critical",
        # Sus títulos no nombran el producto ("Authentication bypass"): se antepone.
        "products_re": r"\bForti[A-Z][A-Za-z]+\b",
    },
    {
        "id": "psirt-paloalto",
        "name": "Palo Alto Networks PSIRT",
        "url": "https://security.paloaltonetworks.com/rss.xml",
        "default_severity": "medium",
        "min_severity": "high",
    },
    {
        "id": "psirt-cisco",
        "name": "Cisco PSIRT",
        "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
        "default_severity": "medium",
        "min_severity": "high",
    },
    {
        "id": "psirt-sophos",
        "name": "Sophos · Avisos de seguridad",
        "url": "https://www.sophos.com/en-us/security-advisories/feed",
        "default_severity": "medium",
        "min_severity": "high",
    },
    # CCN-CERT bloquea (HTTP 403) las IPs de GitHub Actions. Descoméntalo si
    # ejecutas el script desde una IP española (p. ej. un runner self-hosted).
    # {
    #     "id": "ccn-cert",
    #     "name": "CCN-CERT · Alertas",
    #     "url": "https://www.ccn-cert.cni.es/es/seguridad-al-dia/alertas-ccn-cert.feed?type=rss",
    #     "default_severity": "high",
    # },
    # Sin feed RSS utilizable (comprobado): SonicWall, Synology, QNAP, MikroTik,
    # WatchGuard y Ubiquiti. Sus fallos llegan por INCIBE y CISA KEV.
]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Fabricantes/productos habituales en pymes españolas. Si una alerta los
# menciona, se marca como "relevante pyme" y se etiqueta.
PYME_KEYWORDS: dict[str, str] = {
    # clave (regex, minúsculas) -> etiqueta mostrada
    # Microsoft y Google
    # "Windows" a secas no cuenta: muchos productos de terceros dicen "para Linux y Windows".
    r"\bmicrosoft\b|\bwindows (server|1[01]|smb|kernel|defender|hyper-v)\b|\bwin32k\b": "Microsoft",
    r"\bwindows server\b": "Windows Server",
    r"\bexchange\b": "Exchange",
    r"\bsharepoint\b": "SharePoint",
    r"\bteams\b": "Teams",
    r"\bonedrive\b": "OneDrive",
    r"\bentra\b|\bazure ad\b|\bazure active directory\b": "Entra ID",
    r"\boutlook\b|\boffice\b|\b365\b": "Office/M365",
    r"\bdefender\b": "Defender",
    r"\bgoogle workspace\b|\bgmail\b|\bclassroom\b": "Google Workspace",
    # Firewalls y VPN
    r"\bfortinet\b|\bforti(os|gate|client|web|manager|analyzer|proxy|switch|ap|mail|siem|edr|nac|token)\b": "Fortinet",
    r"\bsophos\b": "Sophos",
    r"\bwatchguard\b|\bfirebox\b": "WatchGuard",
    r"\bpalo alto\b|\bpan-os\b|\bglobalprotect\b": "Palo Alto",
    r"\bsonicwall\b|\bsonicos\b": "SonicWall",
    r"\bpfsense\b|\bnetgate\b": "pfSense",
    r"\bopnsense\b": "OPNsense",
    r"\bwireguard\b": "WireGuard",
    r"\bcheck point\b": "Check Point",
    # Networking y Wi-Fi
    r"\bmikrotik\b|\brouteros\b": "MikroTik",
    r"\bubiquiti\b|\bunifi\b": "Ubiquiti",
    r"\bmeraki\b": "Meraki",
    r"\bcisco\b": "Cisco",
    r"\baruba\b": "Aruba",
    r"\btp-link\b|\btplink\b|\bomada\b": "TP-Link",
    r"\bzyxel\b": "Zyxel",
    # Antivirus / EDR
    r"\bcrowdstrike\b|\bfalcon sensor\b": "CrowdStrike",
    r"\bsentinelone\b|\bsentinel one\b": "SentinelOne",
    r"\bbitdefender\b|\bgravityzone\b": "Bitdefender",
    r"\beset\b": "ESET",
    r"\bkaspersky\b": "Kaspersky",
    # Virtualización y sistemas
    r"\bvmware\b|\besxi\b|\bvcenter\b": "VMware",
    r"\bproxmox\b": "Proxmox",
    r"\bhyper-v\b": "Hyper-V",
    r"\bred hat\b|\brhel\b": "Red Hat",
    r"\bubuntu\b|\bcanonical\b": "Ubuntu",
    r"\bdebian\b": "Debian",
    r"\blinux kernel\b|\bkernel de linux\b": "Linux",
    r"\bcitrix\b|\bnetscaler\b": "Citrix",
    r"\bivanti\b": "Ivanti",
    # Almacenamiento y copias
    r"\bveeam\b": "Veeam",
    r"\bsynology\b|\bdiskstation\b": "Synology",
    r"\bqnap\b|\bqts\b|\bquts\b": "QNAP",
    # Acceso remoto / RMM
    r"\banydesk\b": "AnyDesk",
    r"\bteamviewer\b": "TeamViewer",
    r"\brustdesk\b": "RustDesk",
    r"\bscreenconnect\b|\bconnectwise\b": "ScreenConnect",
    r"\bninjaone\b|\bninjarmm\b": "NinjaOne",
    # Hosting y web
    r"\bplesk\b": "Plesk",
    r"\bcpanel\b|\bwhm\b": "cPanel",
    r"\bwordpress\b": "WordPress",
    r"\bprestashop\b": "PrestaShop",
    r"\bapache\b|\btomcat\b": "Apache",
    r"\bnginx\b": "nginx",
    r"\bopenssh\b|\bopenssl\b": "OpenSSH/SSL",
    # Puesto de trabajo
    r"\bchrome\b|\bchromium\b": "Chrome",
    r"\bfirefox\b|\bmozilla\b": "Firefox",
    r"\bedge\b": "Edge",
    r"\badobe\b|\bacrobat\b": "Adobe",
    r"\bapple\b|\biphone\b|\bipados\b|\bmacos\b|\bsafari\b": "Apple",
    r"\bandroid\b": "Android",
    r"\b7-zip\b|\bwinrar\b": "Compresores",
    r"\bhp\b|\bhpe\b|\bdell\b|\blenovo\b": "Hardware",
    # Negocio
    r"\bsage\b|\ba3\b|\bwolters kluwer\b|\bholded\b": "ERP",
    r"\bredsys\b|\bbizum\b|\btpv\b": "Pagos",
    r"\bphishing\b|\bsuplantaci[oó]n\b|\bfraude\b|\bransomware\b": "Fraude/Phishing",
}

# ── Estado de proveedores ────────────────────────────────────────────────────
# Grupos en los que se ordenan las tarjetas del panel.
G_PRODUCTIVIDAD = "Microsoft 365 y Google Workspace"
G_NUBE = "Nube pública (regiones UE)"
G_RED = "CDN y DNS"
G_VPS = "VPS, hosting y servidores"
G_SEGURIDAD = "Perímetro, red y seguridad"
G_REMOTO = "Acceso remoto y RMM"
G_OTROS = "Colaboración y desarrollo"
CLOUD_GROUPS = [G_PRODUCTIVIDAD, G_NUBE, G_VPS, G_RED, G_SEGURIDAD, G_REMOTO, G_OTROS]

# Proveedores con API pública de Atlassian Statuspage (/api/v2/summary.json).
#   base:  URL de la página de estado (o lista de URLs si el proveedor tiene varias).
#   endpoint: por defecto api/v2/summary.json; index.json es un resumen más ligero
#          (sin detalle de componentes) para páginas lentas.
#   watch: [etiqueta, regex] -> solo cuentan los componentes que encajan con la regex
#          (se compara con "Grupo > Componente"). Así una caída de la tienda online
#          o del blog del proveedor no pone su tarjeta en rojo. Sin watch se usa el
#          indicador global de la página.
STATUSPAGE_PROVIDERS: list[dict[str, Any]] = [
    # CDN y DNS
    {"id": "cloudflare", "name": "Cloudflare", "group": G_RED, "base": "https://www.cloudflarestatus.com", "watch": [
        ["DNS", r"^Cloudflare Sites and Services > (Authoritative DNS|DNS Updates|Recursive DNS|DNS Root Servers)$"],
        ["CDN", r"^Cloudflare Sites and Services > (CDN/Cache|Network)$"],
        ["WAF", r"^Cloudflare Sites and Services > (Firewall|Rules|Bot Management|Challenge Platform)$"],
        ["Zero Trust", r"^Cloudflare Sites and Services > (Zero Trust|Access|Gateway|WARP|Cloudflare One Client|Zero Trust Dashboard)$"],
        ["Tunnels", r"^Cloudflare Sites and Services > Tunnel$"],
        ["Nodo Madrid (MAD)", r"\(MAD\)$"],
        ["Nodo Barcelona (BCN)", r"\(BCN\)$"],
    ]},
    # VPS, hosting y servidores (comprobado desde GitHub Actions, noviembre de 2026)
    {"id": "ionos", "name": "IONOS (hosting, VPS y correo)", "group": G_VPS, "base": "https://www.ionos-status.com", "watch": [
        ["Hosting web", r"^Hosting > (Web Hosting|Web Hosting Windows|Wordpress Hosting|Wordpress Pro)$"],
        ["VPS y Cloud Server", r"^Server & Cloud > (VPS|Virtual Server|Cloud Server|Cloud Panel)$"],
        ["Dedicados", r"^Server & Cloud > (Dedicated Server|Managed Dedicated Server)$"],
        ["Correo", r"^Email > (Webmail|Sending Emails|Receiving Emails|Microsoft Exchange)$"],
        ["DNS y SSL", r"^Domains > (DNS|SSL)$"],
        ["Panel y login", r"^IONOS > (IONOS Login|IONOS Control Panel)$"],
        ["Microsoft 365 (IONOS)", r"^Office > Microsoft 365$"],
    ]},
    # Arsys: su summary.json tarda más de 25 s; index.json da el estado global y las incidencias.
    {"id": "arsys", "name": "Arsys", "group": G_VPS, "base": "https://www.arsys-status.es", "endpoint": "index.json"},
    {"id": "ovhcloud", "name": "OVHcloud", "group": G_VPS, "base": [
        "https://web-cloud.status-ovhcloud.com",
        "https://bare-metal-servers.status-ovhcloud.com",
        "https://network.status-ovhcloud.com",
    ], "watch": [
        ["Hosting web", r"^Web Hosting \|\|"],
        ["Correo", r"^Collaborative solutions \|\| (MX Plan|EmailPro|Hosted Exchange|Private Exchange)"],
        ["DNS", r"^DNS \|\| DNS (Anycast|Hosting)"],
        ["Dominios", r"^Domains \|\|"],
        ["VPS", r"^Virtual Private Servers \|\|"],
        ["Dedicados", r"^Dedicated Servers \|\|"],
        ["Backbone", r"Infrastructure \|\| (Backbone|Network Core)$"],
    ]},
    {"id": "ionos-cloud", "name": "IONOS Cloud (IaaS)", "group": G_VPS, "base": "https://status.ionos.cloud", "watch": [
        ["Logroño (ES/VIT)", r"^Location ES/VIT >"],
        ["Frankfurt (DE/FRA)", r"^Location DE/FRA(/2)? >"],
        ["API y panel", r"^APIs and Frontends >"],
    ]},
    {"id": "upcloud", "name": "UpCloud", "group": G_VPS, "base": "https://status.upcloud.com", "watch": [
        ["Madrid · servidores", r"^ES-MAD1 - Spain > ES-MAD1: Cloud Servers$"],
        ["Madrid · red", r"^ES-MAD1 - Spain > ES-MAD1: (Network Connections|NAT Gateways|VPN Gateways|Managed Load Balancer)$"],
        ["Madrid · almacenamiento", r"^ES-MAD1 - Spain > ES-MAD1: (Storage Backends|File Storage)$"],
        ["Madrid · BBDD y Kubernetes", r"^ES-MAD1 - Spain > ES-MAD1: (Managed Databases|Managed Kubernetes)$"],
        ["Frankfurt", r"^DE-FRA1 - Germany > DE-FRA1:"],
    ]},
    {"id": "linode", "name": "Akamai Cloud (Linode)", "group": G_VPS, "base": "https://status.linode.com", "watch": [
        ["Madrid · cómputo", r"^Regions > ES-MAD \(Madrid\)$"],
        ["Madrid · almacenamiento", r"ES-MAD \(Madrid\) (Block Storage|Object Storage|Backups)$"],
        ["Madrid · LKE y NodeBalancers", r"ES-MAD \(Madrid\) (Linode Kubernetes Engine|NodeBalancers)$"],
        ["Frankfurt", r"^Regions > EU-Central \(Frankfurt\)$"],
    ]},
    {"id": "hostinger", "name": "Hostinger", "group": G_VPS, "base": "https://statuspage.hostinger.com", "watch": [
        ["Hosting compartido (UE)", r"^Hostinger Shared Hosting > (NL|LT|UK|FR|DE)-"],
        ["Cloud Hosting (UE)", r"^Hostinger Cloud Hosting > (NL|LT|UK|FR|DE)-"],
        ["VPS", r"VPS"],
        ["Correo", r"^Hostinger Email >"],
        ["hPanel y área de cliente", r"^Core Services > (Client Portal|Hostinger Websites|Billing System)$"],
    ]},
    {"id": "scaleway", "name": "Scaleway", "group": G_VPS, "base": "https://status.scaleway.com", "watch": [
        ["Instancias", r"^Elements - Products > Instances$"],
        ["París (fr-par)", r"^Elements - AZ > fr-par"],
        ["Ámsterdam (nl-ams)", r"^Elements - AZ > nl-ams"],
        ["Dedibox", r"^Dedibox - Products > (Dedibox|Dedibox VPS|Dedibox Console)$"],
        ["Web Hosting", r"> Web Hosting$"],
    ]},
    {"id": "sered", "name": "Sered", "group": G_VPS, "base": "https://status.sered.net", "watch": [
        ["CPD Aire Networks Madrid", r"AireNetworks Madrid$"],
        ["CPD Aire Networks Talavera", r"Aire Networks Talavera$"],
        ["Área de clientes", r"> Area de clientes$"],
    ]},
    {"id": "cpanel", "name": "cPanel (servicios de licencia)", "group": G_VPS, "base": "https://status.cpanel.net", "watch": [
        ["Verificación de licencias", r"> verify\.cpanel\.net$"],
        ["Actualizaciones", r"> (httpupdate|securedownloads)\.cpanel\.net$"],
        ["Manage2 / SSO", r"> (manage2\.cpanel\.net|auth\.sso\.cpanel\.net)$"],
    ]},
    # Perímetro, red y seguridad
    {"id": "forticloud", "name": "FortiCloud", "group": G_SEGURIDAD, "base": "https://status.forticloud.com"},
    {"id": "paloalto", "name": "Palo Alto Networks (cloud)", "group": G_SEGURIDAD, "base": "https://status.paloaltonetworks.com", "watch": [
        ["Prisma Access", r"^Prisma Access >"],
        ["Strata Cloud Manager", r"^Strata Cloud Manager >"],
        ["Content Updates", r"^Content Updates >"],
        ["WildFire UE", r"^WildFire > .*Europe"],
        ["URL Filtering / DNS Security", r"^(Advanced URL Filtering \(AUF\)|DNS Security) >"],
    ]},
    {"id": "watchguard", "name": "WatchGuard Cloud (EMEA)", "group": G_SEGURIDAD, "base": "https://status.watchguard.com", "watch": [
        ["WatchGuard Cloud", r"^WatchGuard Cloud Platform:::EMEA"],
        ["Gestión de Firebox", r"^Firebox Management in WatchGuard Cloud:::EMEA"],
        ["AuthPoint (MFA)", r"^AuthPoint Authentication:::EMEA"],
        ["Endpoint Security", r"^WatchGuard Endpoint Security:::EMEA"],
    ]},
    {"id": "meraki", "name": "Cisco Meraki (Europa)", "group": G_SEGURIDAD, "base": "https://status.meraki.net", "watch": [
        ["Dashboard / API", r"^Europe > (Dashboard|API)$"],
        ["Conectividad", r"^Europe > (Network Device Connectivity|End User Device Connectivity)$"],
        ["Equipos (AP, switch, MX)", r"^Europe > (Access Point|Switch|WAN appliance|Camera)$"],
    ]},
    {"id": "ubiquiti", "name": "Ubiquiti (UniFi)", "group": G_SEGURIDAD, "base": "https://status.ui.com", "watch": [
        ["UniFi Remote Access", r"^UniFi Remote Access >"],
        ["Cuenta UI / SSO", r"^UI Account Management >"],
        ["UniFi Hosting / Teleport", r"> (Official UniFi Hosting|Teleport VPN Service)$"],
    ]},
    {"id": "eset", "name": "ESET", "group": G_SEGURIDAD, "base": "https://status.eset.com", "watch": [
        ["ESET PROTECT (UE)", r"^ESET PROTECT > (Europe|Germany)"],
        ["ESET Inspect (UE)", r"^ESET Inspect > (Europe|Germany)"],
        ["LiveGrid", r"> ESET LiveGrid"],
        ["Business Account / Hub", r"> (ESET Business Account|ESET PROTECT Hub)$"],
    ]},
    {"id": "bitdefender", "name": "Bitdefender GravityZone", "group": G_SEGURIDAD, "base": "https://status.gravityzone.bitdefender.com", "watch": [
        # Instancias 1 (cloudgz) y 2 (cloud). Ajusta la regex a la de tu consola.
        ["Consola", r"(> GravityZone Control Center Single Sign-On|Cloud Instance [12] .*> Management Console$)"],
        ["Comunicación con endpoints", r"Cloud Instance [12] .*> GravityZone -> Endpoint Communication$"],
        ["Agentes (BEST)", r"^Bitdefender Endpoint Security Tools >"],
    ]},
    {"id": "sentinelone", "name": "SentinelOne", "group": G_SEGURIDAD, "base": "https://status.sentinelone.com", "watch": [
        ["Endpoint Security", r"^Endpoint Security >"],
        ["Consola", r"^Singularity Operations Center and Management Console >"],
    ]},
    # Acceso remoto y RMM
    {"id": "teamviewer", "name": "TeamViewer", "group": G_REMOTO, "base": "https://status.teamviewer.com", "watch": [
        ["Conexiones", r"> TeamViewer Services$"],
        ["Management Console", r"> Management Console$"],
        ["Remote Management", r"^Remote Management >"],
    ]},
    {"id": "anydesk", "name": "AnyDesk", "group": G_REMOTO, "base": "https://status.anydesk.com", "watch": [
        ["Red Europa", r"^AnyDesk Global Network > Europe$"],
        ["Cuenta y portal", r"> (AnyDesk Account|Customer Portal)$"],
    ]},
    {"id": "ninjaone", "name": "NinjaOne", "group": G_REMOTO, "base": "https://status.ninjaone.com", "watch": [
        ["Instancia UE", r"Europe \(EU\)$"],
    ]},
    # Colaboración y desarrollo
    {"id": "github", "name": "GitHub", "group": G_OTROS, "base": "https://www.githubstatus.com"},
    {"id": "atlassian", "name": "Atlassian (Jira/Confluence)", "group": G_OTROS, "base": "https://status.atlassian.com"},
    {"id": "zoom", "name": "Zoom", "group": G_OTROS, "base": "https://status.zoom.us"},
    {"id": "dropbox", "name": "Dropbox", "group": G_OTROS, "base": "https://status.dropbox.com"},
    {"id": "digitalocean", "name": "DigitalOcean", "group": G_OTROS, "base": "https://status.digitalocean.com"},
    {"id": "docker", "name": "Docker Hub", "group": G_OTROS, "base": "https://www.dockerstatus.com"},
]
# Sin API de estado pública (comprobado): CrowdStrike, Kaspersky, Sophos Central
# (bloquea peticiones automáticas), SonicWall, Aruba, TP-Link Omada, ScreenConnect,
# RustDesk, Plesk, IONOS hosting, Dinahosting, Arsys, Acens, Redsys, Bizum y las
# operadoras. Los que tienen panel o pasarela pública se vigilan con HTTP_CHECKS.

# Páginas de estado hechas con Uptime Kuma (/api/status-page/<slug>). Cada grupo
# de monitores de la página se muestra como un indicador.
UPTIME_KUMA_PAGES: list[dict[str, Any]] = [
    {"id": "factoriadigital", "name": "Factoría Digital", "group": G_VPS,
     "base": "https://status.factoriadigital.com", "slug": "sistemas"},
]

# Feeds RSS/Atom de incidencias (Cachet, páginas propias…). Una entrada cuenta como
# incidencia activa si se actualizó hace menos de active_hours, su título no indica
# que está resuelta (resolved_re) y, si trae "End: <fecha>", esa fecha no ha pasado.
INCIDENT_FEEDS: list[dict[str, Any]] = [
    {"id": "raiola", "name": "Raiola Networks", "group": G_VPS, "url": "https://status.raiolanetworks.com/rss",
     "page": "https://status.raiolanetworks.com", "active_hours": 24 * 7,
     "resolved_re": r"^\[(Fixed|Resolved|Solucionado|Resuelto)\]"},
    {"id": "hetzner", "name": "Hetzner", "group": G_VPS, "url": "https://status.hetzner.com/en.atom",
     "page": "https://status.hetzner.com", "active_hours": 48,
     "resolved_re": r"\b(resolved|completed|finished|behoben|abgeschlossen)\b"},
    {"id": "contabo", "name": "Contabo", "group": G_VPS, "url": "https://contabo-status.com/rss",
     "page": "https://contabo-status.com", "active_hours": 48,
     "resolved_re": r"\b(resolved|solved|fixed|completed)\b"},
    # Nominalia publica avisos como entradas de blog, sin marca de "resuelto": solo cuentan 24 h.
    {"id": "nominalia", "name": "Nominalia", "group": G_VPS,
     "url": "https://www.nominalia.com/asistencia/cat/incidencia-en-curso/feed/",
     "page": "https://www.nominalia.com/asistencia/cat/incidencia-en-curso/", "active_hours": 24},
]
# Sin página de estado consultable desde GitHub Actions (comprobado): Clouding.io
# (bloquea las IPs de GitHub; probar desde un VPS en España), Vultr y Kamatera
# (desafío anti-bots de Cloudflare), Gigas (certificado TLS no válido), cdmon
# (página generada con JavaScript, sin API), Oracle Cloud (sin API ni RSS) y
# Dinahosting, Stackscale, Webempresa, Hostinet, DonDominio, Loading, Hostalia,
# Neodigit, Axarnet y Acens (no publican página de estado).

# Google Workspace: productos que se muestran como indicadores en la tarjeta.
GOOGLE_WORKSPACE_URL = "https://www.google.com/appsstatus/dashboard/incidents.json"
GWS_PRODUCTS = ["Gmail", "Google Drive", "Admin Console", "Classroom", "Google Meet", "Google Calendar", "Google Sign In"]

# Microsoft 365: canal público de status.cloud.microsoft. Microsoft solo lo usa en
# incidencias generalizadas que impiden ver el Service health del tenant. El detalle
# por servicio requiere Graph (variables M365_* más abajo).
M365_PUBLIC_URL = "https://status.cloud.microsoft/api/posts/mac"
M365_SERVICES = [  # [etiqueta, regex sobre el nombre del servicio en Graph]
    ["Exchange Online", r"^Exchange Online$"],
    ["Teams", r"^Microsoft Teams$"],
    ["SharePoint", r"^SharePoint Online$"],
    ["OneDrive", r"^OneDrive"],
    ["Entra ID", r"Entra|Azure Active Directory|Identity Service"],
    ["Defender for Endpoint", r"Defender for Endpoint"],
]

GCP_INCIDENTS_URL = "https://status.cloud.google.com/incidents.json"
GCP_LOCATIONS = {"europe-southwest1": "Madrid", "europe-west3": "Frankfurt", "europe-west1": "Bélgica"}
GCP_GLOBAL_IDS = {"global", "europe", "eu", "multi-region-europe"}

SLACK_URL = "https://slack-status.com/api/v2.0.0/current"

AZURE_RSS_URL = "https://rssfeed.azure.status.microsoft/en-us/status/feed/"
AZURE_REGIONS = {"Spain Central": "España Central", "West Europe": "Europa Oeste",
                 "North Europe": "Europa Norte (Irlanda)", "Germany West Central": "Alemania"}
AZURE_NON_EU_RE = re.compile(r"\b(US|Asia|Japan|Australia|India|Brazil|Canada|Korea|Africa|UAE|Qatar|Israel|Mexico|Chile|China)\b")

AWS_RSS_URL = "https://status.aws.amazon.com/rss/all.rss"
# Regiones AWS vigiladas. Los avisos de servicios globales (sin región) van a "Global".
AWS_REGIONS = {"eu-south-2": "España", "eu-west-1": "Irlanda", "eu-central-1": "Frankfurt"}
AWS_ACTIVE_WINDOW_HOURS = 12

# Comprobaciones HTTP. Se considera "caído" solo tras 2 intentos fallidos.
#   follow_redirects: False -> una redirección (3xx) ya cuenta como "responde".
HTTP_CHECKS: list[dict[str, Any]] = [
    # Administración Pública
    {"id": "aeat", "name": "AEAT · Sede electrónica", "group": "Administración", "url": "https://sede.agenciatributaria.gob.es/"},
    {"id": "aeat-www1", "name": "AEAT · SII / VERI*FACTU (www1)", "group": "Administración",
     "url": "https://www1.agenciatributaria.gob.es/wlpl/TIKE-CONT/ws/SistemaFacturacion/VerifactuSOAP", "follow_redirects": False},
    {"id": "seg-social", "name": "Seguridad Social · Sede", "group": "Administración", "url": "https://sede.seg-social.gob.es/"},
    {"id": "sepe", "name": "SEPE · Sede", "group": "Administración", "url": "https://sede.sepe.gob.es/"},
    {"id": "clave", "name": "Cl@ve", "group": "Administración", "url": "https://clave.gob.es/"},
    {"id": "fnmt", "name": "FNMT · Sede (certificados)", "group": "Administración", "url": "https://www.sede.fnmt.gob.es/"},
    {"id": "fnmt-ocsp", "name": "FNMT · OCSP (validación)", "group": "Administración",
     "url": "http://ocspfnmtrcmca.cert.fnmt.es/ocspfnmtrcmca/OcspResponder", "follow_redirects": False},
    {"id": "dehu", "name": "DEHú · Notificaciones", "group": "Administración", "url": "https://dehu.redsara.es/"},
    {"id": "face", "name": "FACe · Facturas", "group": "Administración", "url": "https://face.gob.es/"},
    {"id": "boe", "name": "BOE", "group": "Administración", "url": "https://www.boe.es/"},
    {"id": "dgt", "name": "DGT · Sede", "group": "Administración", "url": "https://sede.dgt.gob.es/"},
    # Pagos
    {"id": "redsys", "name": "Redsys · TPV virtual (SIS)", "group": "Pagos", "url": "https://sis.redsys.es/sis/realizarPago"},
    # Accesos cloud de uso diario
    {"id": "m365-login", "name": "Microsoft Entra ID (login)", "group": "Accesos cloud", "url": "https://login.microsoftonline.com/"},
    {"id": "outlook", "name": "Outlook Web", "group": "Accesos cloud", "url": "https://outlook.office.com/"},
    {"id": "teams-web", "name": "Teams (web)", "group": "Accesos cloud", "url": "https://teams.microsoft.com/"},
    {"id": "m365-portal", "name": "Portal Microsoft 365", "group": "Accesos cloud", "url": "https://www.office.com/"},
    {"id": "google-login", "name": "Google (login)", "group": "Accesos cloud", "url": "https://accounts.google.com/"},
    # Hosting español sin página de estado pública: se comprueba su panel o su web.
    {"id": "ionos-panel", "name": "IONOS · Área de cliente", "group": "Hosting", "url": "https://login.ionos.es/"},
    {"id": "dinahosting-panel", "name": "Dinahosting · Panel", "group": "Hosting", "url": "https://panel.dinahosting.com/"},
    {"id": "ovh-manager", "name": "OVHcloud · Manager", "group": "Hosting", "url": "https://www.ovh.com/manager/"},
    {"id": "arsys-web", "name": "Arsys · Web", "group": "Hosting", "url": "https://www.arsys.es/"},
    {"id": "acens-web", "name": "Acens · Web", "group": "Hosting", "url": "https://www.acens.com/"},
]
# No se pueden comprobar desde GitHub Actions: Sistema RED/SILTRA (no responde a
# IPs de fuera de España), Red SARA (red interna de las AAPP), Bizum y las
# operadoras (sin endpoint público). Con un runner propio en España puedes
# añadirlas con EXTRA_CHECKS.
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
            if len(child) and _local(child.tag) != "link":  # Atom <content type="xhtml"><div>…
                text = " ".join(t.strip() for t in child.itertext() if t.strip())
                if text:
                    return text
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
_CVSS_RE = re.compile(r"cvss", re.IGNORECASE)
# Puntuación tras "CVSS": se exige decimal (8.1, 9,8, 10.0) para no confundirla con
# la versión del estándar ("CVSSv3", "CVSS v3.1").
_CVSS_SCORE_RE = re.compile(r"(?<![\d.v])(10(?:[.,]0)?|\d[.,]\d)(?![\d.])")
_SEV_WORD_RE = re.compile(
    r"(?:importancia|severidad|criticidad|gravedad|severity)\s*[:\-]?\s*(?:\d\s*-\s*)?"
    r"(cr[ií]tica|critical|alta|high|media|medium|baja|low|informational|informativa)",
    re.IGNORECASE,
)
_WORD_MAP = {"critica": "critical", "crítica": "critical", "critical": "critical",
             "alta": "high", "high": "high", "media": "medium", "medium": "medium",
             "baja": "low", "low": "low", "informational": "info", "informativa": "info"}


def detect_severity(text: str, default: str) -> str:
    if m := _IMPORTANCE_RE.search(text):
        return {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}[int(m.group(1))]
    if m := _SEV_WORD_RE.search(text):
        return _WORD_MAP.get(m.group(1).lower(), default)
    scores = []
    for m in _CVSS_RE.finditer(text):
        window = re.sub(r"v?\d\.\d\s*(?=[:)\]]|base|score|puntuaci)", " ", text[m.end():m.end() + 60], flags=re.I)
        if n := _CVSS_SCORE_RE.search(window):
            v = float(n.group(1).replace(",", "."))
            if 0 <= v <= 10:
                scores.append(v)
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

def collect_feed(source: dict[str, Any]) -> list[dict[str, Any]]:
    headers = {"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"}
    try:
        resp = http_get(source["url"], headers=headers, timeout=FEED_TIMEOUT)
    except requests.exceptions.ConnectionError as exc:
        if isinstance(exc, requests.exceptions.Timeout):
            raise  # timeout: no se reintenta (ya se ha esperado FEED_TIMEOUT)
        time.sleep(3)  # error de conexión rápido: un reintento
        resp = http_get(source["url"], headers=headers, timeout=FEED_TIMEOUT)
    alerts = []
    for it in parse_feed(resp.content):
        summary = tidy_summary(clean_text(it["summary_raw"], 1200), it["title"])
        full = f"{it['title']} {clean_text(it['summary_raw'], 5000)}"
        title = it["title"]
        if source.get("products_re"):
            products = list(dict.fromkeys(re.findall(source["products_re"], full)))[:3]
            if products and not any(p.lower() in title.lower() for p in products):
                title = f"{', '.join(products)}: {title}"
        alerts.append(build_alert(
            source,
            title=title,
            url=it["link"],
            published=it["published"],
            summary=summary,
            severity=detect_severity(full, source.get("default_severity", "medium")),
            uid=short_id(it["guid"] or it["link"] or it["title"]),
        ))
    if source.get("min_severity"):
        limit = SEVERITY_ORDER.index(source["min_severity"])
        alerts = [a for a in alerts if SEVERITY_ORDER.index(a["severity"]) <= limit]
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
_SP_COMPONENT = {"operational": "operational", "degraded_performance": "degraded",
                 "partial_outage": "partial_outage", "major_outage": "major_outage",
                 "under_maintenance": "maintenance"}


def aggregate(statuses: list[str]) -> tuple[str, str]:
    """Estado de un indicador que agrupa varios componentes.

    Si el grupo es grande (p. ej. 40 clústeres de hosting) y falla menos del
    20 %, se muestra como "degradado" en vez de "caída": afecta a algunos
    clientes, no a todos. Devuelve (estado, detalle para el tooltip).
    """
    if not statuses:
        return "unknown", "Ningún componente coincide (¿ha cambiado el nombre en la página del proveedor?)"
    bad = [s for s in statuses if s != "operational"]
    detail = (f"{len(bad)} de {len(statuses)} componente(s) con incidencias" if bad
              else f"{len(statuses)} componente(s) operativo(s)")
    if not bad:
        return "operational", detail
    if all(s == "maintenance" for s in bad):
        return "maintenance", detail
    status = worst([s for s in bad if s != "maintenance"])
    if status == "major_outage" and len(bad) < len(statuses):
        status = "partial_outage"  # "Caído" solo si fallan todos los componentes del indicador
    if len(statuses) > 5 and len(bad) / len(statuses) < 0.2 and status in ("partial_outage", "major_outage"):
        status = "degraded"
    return status, detail


def card(cid: str, name: str, group: str, url: str | None, status: str, description: str,
         incidents: list[dict[str, Any]], components: list[dict[str, Any]] | None = None,
         note: str | None = None) -> dict[str, Any]:
    out = {"id": cid, "name": name, "group": group, "url": url, "status": status, "description": description,
           "components": components or [], "incidents": incidents[:6]}
    if note:
        out["note"] = note  # texto fijo que se muestra siempre en la tarjeta
    return out


def chips_from_incidents(labels: list[str], incidents: list[tuple[set[str], str]]) -> list[dict[str, Any]]:
    """Indicadores por etiqueta a partir de incidencias (conjunto de etiquetas afectadas, impacto)."""
    out = []
    for label in labels:
        hits = [impact for affected, impact in incidents if label in affected]
        out.append({"name": label, "status": worst(hits) if hits else "operational",
                    "detail": f"{len(hits)} incidencia(s) abierta(s)" if hits else "Sin incidencias"})
    return out


def collect_statuspage(p: dict[str, Any]) -> dict[str, Any]:
    bases = p["base"] if isinstance(p["base"], list) else [p["base"]]
    comps, incidents_raw, indicators, descriptions = [], [], [], []
    for base in bases:
        data = http_get(f"{base.rstrip('/')}/{p.get('endpoint', 'api/v2/summary.json')}").json()
        groups = {c["id"]: c["name"] for c in data.get("components", []) if c.get("group")}
        for c in data.get("components", []):
            if not c.get("group"):
                comps.append({"id": c["id"], "path": f"{groups.get(c.get('group_id'), '')} > {c['name']}",
                              "status": _SP_COMPONENT.get(c.get("status"), "unknown")})
        indicators.append(_SP_INDICATOR.get(data.get("status", {}).get("indicator", ""), "unknown"))
        descriptions.append(data.get("status", {}).get("description", ""))
        for i in data.get("incidents", []):
            if (i.get("status") or "").lower() in ("resolved", "postmortem", "completed"):
                continue  # index.json incluye también las incidencias recientes ya cerradas
            incidents_raw.append((i, base, "incident"))
        for m in data.get("scheduled_maintenances", []):
            if m.get("status") in ("in_progress", "verifying"):
                incidents_raw.append((m, base, "maintenance"))

    watch = p.get("watch")
    watched_ids: set[str] = set()
    components = []
    if watch:
        for label, pattern in watch:
            rx = re.compile(pattern, re.IGNORECASE)
            matched = [c for c in comps if rx.search(c["path"])]
            watched_ids |= {c["id"] for c in matched}
            st, detail = aggregate([c["status"] for c in matched])
            components.append({"name": label, "status": st, "detail": detail})
        status = worst([c["status"] for c in components if c["status"] != "unknown"]) if components else "unknown"
        if all(c["status"] == "unknown" for c in components):
            status = "unknown"
    else:
        status = worst(indicators)

    incidents = []
    for i, base, kind in incidents_raw:
        if watch:
            ids = {c.get("id") for c in i.get("components", [])}
            if not ids & watched_ids:
                continue  # incidencia de un componente que no vigilamos
        incidents.append({
            "title": clean_text(i.get("name"), 200),
            "status": "mantenimiento" if kind == "maintenance" else i.get("status", ""),
            "impact": "maintenance" if kind == "maintenance" else _SP_IMPACT.get(i.get("impact", ""), "degraded"),
            "url": safe_url(i.get("shortlink")) or base,
        })
    if not watch and status == "operational" and any(x["impact"] == "maintenance" for x in incidents):
        status = "maintenance"

    if watch:
        bad = [c["name"] for c in components if c["status"] not in ("operational", "unknown")]
        description = f"Afectado: {', '.join(bad)}" if bad else "Servicios vigilados operativos"
    else:
        description = "; ".join(d for d in descriptions if d)
    return card(p["id"], p["name"], p.get("group", G_OTROS), bases[0], status, description, incidents, components)


_GWS_IMPACT = {"SERVICE_OUTAGE": "major_outage", "SERVICE_DISRUPTION": "partial_outage",
               "SERVICE_INFORMATION": "degraded"}


def collect_google_workspace() -> dict[str, Any]:
    data = http_get(GOOGLE_WORKSPACE_URL).json()
    watched = {p.lower(): p for p in GWS_PRODUCTS}
    raw, incidents = [], []
    for inc in data:
        if inc.get("end"):
            continue
        names = {inc.get("service_name", "")} | {p.get("title", "") for p in inc.get("affected_products", [])}
        affected = {watched[n.lower()] for n in names if n and n.lower() in watched}
        if not affected:
            continue
        impact = _GWS_IMPACT.get(inc.get("status_impact", ""), "degraded")
        raw.append((affected, impact))
        incidents.append({
            "title": clean_text(f"{', '.join(sorted(affected))}: {inc.get('external_desc', '')}", 200),
            "status": (inc.get("most_recent_update") or {}).get("status", "").lower().replace("_", " ") or "abierta",
            "impact": impact,
            "url": f"https://www.google.com/appsstatus/dashboard/{inc.get('uri', '')}",
        })
    chips = chips_from_incidents(GWS_PRODUCTS, raw)
    status = worst([c["status"] for c in chips])
    return card("google-workspace", "Google Workspace", G_PRODUCTIVIDAD, "https://www.google.com/appsstatus/dashboard/",
                status, f"{len(incidents)} incidencia(s) abierta(s)" if incidents else "Productos vigilados operativos",
                incidents, chips)


def collect_m365_public() -> dict[str, Any]:
    post = http_get(M365_PUBLIC_URL).json()
    state = (post.get("Status") or "").strip()
    active = bool(state) and state.lower() not in ("available", "operational")
    incidents = []
    if active:
        incidents.append({"title": clean_text(post.get("Title") or post.get("Message") or "Incidencia generalizada en Microsoft 365", 200),
                          "status": state, "impact": "partial_outage", "url": "https://status.cloud.microsoft/"})
    note = None if (M365_TENANT_ID and M365_CLIENT_ID) else (
        "Solo incidencias generalizadas. Para ver Exchange Online, Teams, SharePoint, OneDrive "
        "y Entra ID de tu tenant por separado, configura Graph (ver README).")
    return card("m365-public", "Microsoft 365 (aviso público)", G_PRODUCTIVIDAD, "https://status.cloud.microsoft/",
                "partial_outage" if active else "operational",
                "Microsoft ha publicado una incidencia generalizada." if active else
                "Sin incidencias generalizadas publicadas por Microsoft.", incidents, note=note)


_M365_HEALTH = {"serviceinterruption": "major_outage", "servicedegradation": "partial_outage",
                "extendedrecovery": "degraded", "restoringservice": "degraded", "investigating": "degraded",
                "verifyingservice": "degraded", "investigationsuspended": "degraded"}


def collect_m365() -> dict[str, Any]:
    token = SESSION.post(
        f"https://login.microsoftonline.com/{M365_TENANT_ID}/oauth2/v2.0/token",
        data={"client_id": M365_CLIENT_ID, "client_secret": M365_CLIENT_SECRET,
              "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"},
        timeout=HTTP_TIMEOUT,
    )
    token.raise_for_status()
    auth = {"Authorization": f"Bearer {token.json()['access_token']}"}
    overview = http_get("https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/healthOverviews", headers=auth).json()
    services = [(s.get("service", ""), _M365_HEALTH.get((s.get("status") or "").lower(), "operational"))
                for s in overview.get("value", [])]
    chips = []
    for label, pattern in M365_SERVICES:
        rx = re.compile(pattern, re.IGNORECASE)
        hits = [st for name, st in services if rx.search(name)]
        chips.append({"name": label, "status": worst(hits) if hits else "unknown",
                      "detail": ", ".join(name for name, _ in services if rx.search(name)) or "Servicio no encontrado en el tenant"})

    issues = http_get("https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/issues",
                      params={"$filter": "isResolved eq false", "$top": "50"}, headers=auth).json()
    incidents = []
    for i in issues.get("value", []):
        impact = "partial_outage" if i.get("classification") == "incident" else "degraded"
        incidents.append({"title": clean_text(f"[{i.get('id', '')}] {i.get('service', '')}: {i.get('title', '')}", 200),
                          "status": i.get("status", ""), "impact": impact,
                          "url": "https://admin.microsoft.com/#/servicehealth"})
    incidents.sort(key=lambda x: STATUS_ORDER.index(x["impact"]))
    status = worst([c["status"] for c in chips if c["status"] != "unknown"])
    return card("m365", "Microsoft 365 (tu tenant)", G_PRODUCTIVIDAD, "https://admin.microsoft.com/#/servicehealth",
                status, f"{len(incidents)} aviso(s) sin resolver" if incidents else "Sin avisos abiertos",
                incidents, chips)


def collect_gcp() -> dict[str, Any]:
    data = http_get(GCP_INCIDENTS_URL).json()
    labels = list(GCP_LOCATIONS.values()) + ["Global / multirregión UE"]
    raw, incidents = [], []
    for inc in data:
        if inc.get("end"):
            continue
        locs = {loc.get("id", "") for loc in inc.get("currently_affected_locations", [])}
        affected = {GCP_LOCATIONS[x] for x in locs if x in GCP_LOCATIONS}
        if locs & GCP_GLOBAL_IDS:
            affected.add("Global / multirregión UE")
        if not affected:
            continue
        impact = _GWS_IMPACT.get(inc.get("status_impact", ""), "degraded")
        raw.append((affected, impact))
        incidents.append({"title": clean_text(f"{inc.get('service_name', '')}: {inc.get('external_desc', '')}", 200),
                          "status": ", ".join(sorted(affected)), "impact": impact,
                          "url": f"https://status.cloud.google.com/{inc.get('uri', '')}"})
    chips = chips_from_incidents(labels, raw)
    return card("gcp", "Google Cloud (GCP)", G_NUBE, "https://status.cloud.google.com/",
                worst([c["status"] for c in chips]),
                f"{len(incidents)} incidencia(s) en regiones vigiladas" if incidents else "Sin incidencias en regiones vigiladas",
                incidents, chips)


_KUMA_STATUS = {1: "operational", 0: "major_outage", 2: "degraded", 3: "maintenance"}


def collect_uptime_kuma(p: dict[str, Any]) -> dict[str, Any]:
    base = p["base"].rstrip("/")
    page = http_get(f"{base}/api/status-page/{p['slug']}").json()
    beats = http_get(f"{base}/api/status-page/heartbeat/{p['slug']}").json().get("heartbeatList", {})
    latest = {str(mid): _KUMA_STATUS.get((hb[-1] or {}).get("status"), "unknown") for mid, hb in beats.items() if hb}
    components, incidents = [], []
    for grp in page.get("publicGroupList", []):
        monitors = grp.get("monitorList", [])
        statuses = [latest.get(str(m.get("id")), "unknown") for m in monitors]
        if all(x == "unknown" for x in statuses):
            continue  # grupo sin latidos publicados: no se muestra
        st, detail = aggregate([x for x in statuses if x != "unknown"])
        components.append({"name": clean_text(grp.get("name"), 60), "status": st, "detail": detail})
        for m, mst in zip(monitors, statuses):
            if mst not in ("operational", "unknown"):
                incidents.append({"title": f"{grp.get('name')}: {m.get('name')}", "status": _STATUS_ES.get(mst, mst),
                                  "impact": mst, "url": f"{base}/status/{p['slug']}"})
    for inc in [page.get("incident")] + list(page.get("incidents") or []):
        if isinstance(inc, dict) and inc.get("title"):
            incidents.insert(0, {"title": clean_text(f"{inc['title']}: {inc.get('content', '')}", 200), "status": "aviso",
                                 "impact": "degraded", "url": f"{base}/status/{p['slug']}"})
    status = worst([c["status"] for c in components if c["status"] != "unknown"])
    bad = [c["name"] for c in components if c["status"] not in ("operational", "unknown")]
    return card(p["id"], p["name"], p.get("group", G_OTROS), f"{base}/status/{p['slug']}", status,
                f"Afectado: {', '.join(bad)}" if bad else "Todos los monitores operativos", incidents, components)


_STATUS_ES = {"major_outage": "caído", "partial_outage": "caída parcial", "degraded": "degradado", "maintenance": "mantenimiento"}
_FEED_END_RE = re.compile(r"\bEnd:\s*(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)", re.IGNORECASE)
_FEED_START_RE = re.compile(r"\bStart:\s*(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)", re.IGNORECASE)


def collect_incident_feed(p: dict[str, Any]) -> dict[str, Any]:
    items = parse_feed(http_get(p["url"], timeout=FEED_TIMEOUT).content)
    now = now_utc()
    cutoff = now - timedelta(hours=p.get("active_hours", 48))
    resolved = re.compile(p.get("resolved_re", r"$^"), re.IGNORECASE)
    incidents = []
    for it in items:
        if not it["published"] or it["published"] < cutoff or resolved.search(it["title"]):
            continue
        body = clean_text(it["summary_raw"], 4000)
        end = _FEED_END_RE.search(body)
        if end and (parse_date(end.group(1)) or now) <= now:
            continue  # ya terminó
        start = _FEED_START_RE.search(body)
        if start and (parse_date(start.group(1)) or now) > now:
            continue  # mantenimiento programado que aún no ha empezado
        text = f"{it['title']} {body[:500]}"
        if re.search(r"maint|wartung|mantenimiento", text, re.IGNORECASE):
            impact = "maintenance"
        elif re.search(r"outage|down\b|failure|unavailable|ausfall|caíd|caid|no disponible|ddos", text, re.IGNORECASE):
            impact = "partial_outage"
        else:
            impact = "degraded"
        incidents.append({"title": it["title"], "status": abs_es(it["published"]), "impact": impact,
                          "url": safe_url(it["link"]) or p.get("page")})
    status = worst([i["impact"] for i in incidents])
    return card(p["id"], p["name"], p.get("group", G_OTROS), p.get("page"), status,
                f"{len(incidents)} incidencia(s) abierta(s)" if incidents else "Sin incidencias abiertas", incidents)


def abs_es(dt: datetime | None) -> str:
    """Fecha corta en hora peninsular para textos de incidencias."""
    if not dt:
        return ""
    return dt.astimezone(ZoneInfo("Europe/Madrid")).strftime("act. %d/%m %H:%M")


def collect_slack() -> dict[str, Any]:
    data = http_get(SLACK_URL).json()
    impact_map = {"outage": "major_outage", "incident": "partial_outage", "notice": "degraded"}
    incidents = [{
        "title": clean_text(i.get("title"), 200),
        "status": i.get("status", ""),
        "impact": impact_map.get(i.get("type", ""), "degraded"),
        "url": safe_url(i.get("url")) or "https://slack-status.com",
    } for i in data.get("active_incidents", [])]
    return card("slack", "Slack", G_OTROS, "https://slack-status.com", worst([i["impact"] for i in incidents]),
                "Incidencias activas" if incidents else "Todos los servicios operativos", incidents)


def collect_azure() -> dict[str, Any]:
    # El feed de Azure solo contiene incidencias activas: vacío = todo OK.
    items = parse_feed(http_get(AZURE_RSS_URL).content)
    labels = list(AZURE_REGIONS.values()) + ["Global"]
    raw, incidents = [], []
    for i in items:
        text = f"{i['title']} {clean_text(i['summary_raw'], 3000)}"
        affected = {label for region, label in AZURE_REGIONS.items() if region.lower() in text.lower()}
        if not affected:
            if AZURE_NON_EU_RE.search(text):
                continue  # solo menciona regiones fuera de la UE
            affected = {"Global"}
        raw.append((affected, "partial_outage"))
        incidents.append({"title": i["title"], "status": ", ".join(sorted(affected)), "impact": "partial_outage",
                          "url": safe_url(i["link"]) or "https://azure.status.microsoft"})
    chips = chips_from_incidents(labels, raw)
    return card("azure", "Microsoft Azure", G_NUBE, "https://azure.status.microsoft/es-es/status",
                worst([c["status"] for c in chips]),
                "Incidencias en regiones vigiladas" if incidents else "Sin incidencias publicadas en regiones vigiladas",
                incidents, chips)


def collect_aws() -> dict[str, Any]:
    items = parse_feed(http_get(AWS_RSS_URL).content)
    cutoff = now_utc() - timedelta(hours=AWS_ACTIVE_WINDOW_HOURS)
    labels = list(AWS_REGIONS.values()) + ["Global"]
    raw, incidents = [], []
    for i in items:
        if not i["published"] or i["published"] < cutoff:
            continue
        if re.search(r"resolved|operating normally", i["title"], re.I):
            continue
        region = AWS_REGION_RE.search(f"{i['title']} {i['guid'] or ''}")
        if region and region.group(1) not in AWS_REGIONS:
            continue
        label = AWS_REGIONS[region.group(1)] if region else "Global"
        raw.append(({label}, "degraded"))
        incidents.append({"title": i["title"], "status": label, "impact": "degraded",
                          "url": "https://health.aws.amazon.com/health/status"})
    chips = chips_from_incidents(labels, raw)
    return card("aws", "AWS", G_NUBE, "https://health.aws.amazon.com/health/status",
                worst([c["status"] for c in chips]),
                "Avisos recientes en regiones vigiladas" if incidents else "Sin avisos recientes en regiones vigiladas",
                incidents, chips)


def run_http_check(check: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
    status, code, latency, detail = "major_outage", None, None, ""
    follow = check.get("follow_redirects", True)
    for attempt in (1, 2):
        t0 = time.monotonic()
        try:
            with SESSION.get(check["url"], timeout=HTTP_TIMEOUT, allow_redirects=follow, stream=True) as r:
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

    # Un único fallo desde el runner (que está fuera de España) no basta: puede ser
    # un corte puntual entre GitHub y el servidor. Se confirma en la siguiente ronda.
    fails = 0
    if status == "major_outage":
        fails = int((previous or {}).get("fails", 0)) + 1
        if fails < HTTP_CONFIRM_RUNS:
            status = "degraded"
            detail = f"{detail} · sin confirmar: se vuelve a comprobar en la próxima ronda"

    since = iso(now_utc())
    if previous and previous.get("status") == status and previous.get("since"):
        since = previous["since"]
    return {"id": check["id"], "name": check["name"], "group": check.get("group", "Otros"),
            "url": check["url"], "status": status, "http_code": code, "latency_ms": latency,
            "since": since, "detail": detail, "fails": fails}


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


def update_history(previous: dict[str, Any], cloud: list[dict[str, Any]],
                   checks: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Historial de caídas sin base de datos: se guarda en el propio data.json.

    Un evento se abre cuando un servicio deja de estar operativo y se cierra en
    la primera ejecución en la que vuelve a estarlo. La precisión es la del cron
    (unos 30 min). "Sin datos" (fuente caída) no abre ni cierra nada.
    """
    services = [{
        "id": c["id"], "name": c["name"], "kind": "cloud", "group": c.get("group", ""), "status": c["status"],
        "detail": (c["incidents"][0]["title"] if c.get("incidents") else c.get("description", "")),
        "components": [x["name"] for x in c.get("components", []) if x["status"] not in ("operational", "unknown")],
    } for c in cloud] + [{
        "id": c["id"], "name": c["name"], "kind": "check", "group": c.get("group", ""), "status": c["status"],
        "detail": c.get("detail", ""), "components": [],
    } for c in checks]

    t = iso(now)
    events = [dict(e) for e in previous.get("history", [])]
    open_by_svc = {e["svc"]: e for e in events if not e.get("end")}
    for svc in services:
        st = svc["status"]
        if st == "unknown":
            continue
        ev = open_by_svc.get(svc["id"])
        if st == "operational":
            if ev:
                ev["end"] = t
            continue
        if ev is None:
            ev = {"id": f"{svc['id']}@{t}", "svc": svc["id"], "name": svc["name"], "kind": svc["kind"],
                  "group": svc["group"], "status": st, "start": t, "end": None,
                  "detail": clean_text(svc["detail"], 200), "components": sorted(svc["components"])}
            events.append(ev)
            open_by_svc[svc["id"]] = ev
        else:
            if STATUS_ORDER.index(st) < STATUS_ORDER.index(ev["status"]):
                ev["status"] = st  # se guarda el peor estado alcanzado
            ev["components"] = sorted(set(ev["components"]) | set(svc["components"]))
            if not ev.get("detail") and svc["detail"]:
                ev["detail"] = clean_text(svc["detail"], 200)

    current = {svc["id"] for svc in services}
    for e in events:  # servicios retirados de la configuración
        if not e.get("end") and e["svc"] not in current:
            e["end"] = t

    cutoff = now - timedelta(days=HISTORY_DAYS)
    events = [e for e in events if not e.get("end") or (parse_date(e["end"]) or now) >= cutoff]
    events.sort(key=lambda e: e["start"], reverse=True)
    return events[:HISTORY_MAX_EVENTS]


def fingerprint(data: dict[str, Any]) -> str:
    """Huella de lo 'relevante': ignora marcas de tiempo y latencias."""
    stable = {k: v for k, v in data.items() if k not in ("generated_at", "fingerprint")}
    stable["checks"] = [{k: v for k, v in c.items() if k != "latency_ms"} for c in data["checks"]]
    stable["sources"] = [{"id": s["id"], "error": not s["ok"] and not s.get("transient")} for s in data["sources"]]
    return hashlib.sha256(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def build(previous: dict[str, Any]) -> dict[str, Any]:
    prev_checks = {c["id"]: c for c in previous.get("checks", [])}
    checks_cfg = HTTP_CHECKS + load_extra_checks()

    # (id, nombre, grupo, función)
    cloud_jobs: list[tuple[str, str, str, Callable[[], Any]]] = [
        ("m365-public", "Microsoft 365 (aviso público)", G_PRODUCTIVIDAD, collect_m365_public),
        ("google-workspace", "Google Workspace", G_PRODUCTIVIDAD, collect_google_workspace),
        ("azure", "Microsoft Azure", G_NUBE, collect_azure),
        ("aws", "AWS", G_NUBE, collect_aws),
        ("gcp", "Google Cloud (GCP)", G_NUBE, collect_gcp),
        ("slack", "Slack", G_OTROS, collect_slack),
    ] + [(p["id"], p["name"], p.get("group", G_OTROS), (lambda p=p: collect_statuspage(p))) for p in STATUSPAGE_PROVIDERS] \
      + [(p["id"], p["name"], p.get("group", G_OTROS), (lambda p=p: collect_uptime_kuma(p))) for p in UPTIME_KUMA_PAGES] \
      + [(p["id"], p["name"], p.get("group", G_OTROS), (lambda p=p: collect_incident_feed(p))) for p in INCIDENT_FEEDS]
    if M365_TENANT_ID and M365_CLIENT_ID and M365_CLIENT_SECRET:
        cloud_jobs.insert(0, ("m365", "Microsoft 365 (tu tenant)", G_PRODUCTIVIDAD, collect_m365))

    with ThreadPoolExecutor(max_workers=16) as pool:
        feed_f = [(s, pool.submit(guarded, s["id"], s["name"], lambda s=s: collect_feed(s))) for s in SECURITY_FEEDS]
        kev_f = pool.submit(guarded, "cisa-kev", "CISA KEV", collect_kev)
        cloud_f = [(jid, name, group, pool.submit(guarded, jid, f"Estado {name}", fn)) for jid, name, group, fn in cloud_jobs]
        check_f = [pool.submit(run_http_check, c, prev_checks.get(c["id"])) for c in checks_cfg]

        sources, alerts, cloud = [], [], []
        for _, fut in feed_f + [(None, kev_f)]:
            result, src = fut.result()
            sources.append(src)
            alerts.extend(result or [])
        for jid, name, group, fut in cloud_f:
            result, src = fut.result()
            sources.append(src)
            cloud.append(result or card(jid, name, group, None, "unknown", "No se pudo consultar la fuente", []))
        checks = [f.result() for f in check_f]

    # Fallos puntuales: una fuente solo se marca en error tras SOURCE_GRACE_RUNS
    # fallos seguidos. Antes aparece como "fallo puntual" (transient).
    prev_sources = {s["id"]: s for s in previous.get("sources", [])}
    for src in sources:
        prev = prev_sources.get(src["id"], {})
        if src["ok"]:
            src.update(fails=0, failing_since=None, transient=False)
        else:
            fails = int(prev.get("fails", 0)) + 1
            src.update(fails=fails, failing_since=prev.get("failing_since") or iso(now_utc()),
                       transient=fails < SOURCE_GRACE_RUNS)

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
    failed = {s["id"] for s in sources if not s["ok"]}          # para conservar alertas
    failed_shown = {s["id"] for s in sources if not s["ok"] and not s.get("transient")}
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
        "sources_failed": len(failed_shown),
        "sources_total": len(sources),
    }

    cloud.sort(key=lambda c: (CLOUD_GROUPS.index(c["group"]) if c["group"] in CLOUD_GROUPS else len(CLOUD_GROUPS),
                              STATUS_ORDER.index(c["status"]), c["name"].lower()))
    history = update_history(previous, cloud, checks, now)
    return {
        "schema_version": SCHEMA_VERSION,
        "cloud_groups": CLOUD_GROUPS,
        # Etiquetas de fabricante que el panel ofrece en "Mi Stack".
        "known_tags": sorted(set(PYME_KEYWORDS.values()) | {"Explotada", "Ransomware"}, key=str.lower),
        "history_since": previous.get("history_since") or iso(now),
        "history_days": HISTORY_DAYS,
        "generated_at": iso(now),
        "heartbeat_hours": HEARTBEAT_HOURS,
        "is_sample": False,
        "summary": summary,
        "alerts": alerts,
        "cloud": cloud,
        "checks": checks,
        "sources": sources,
        "history": history,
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
