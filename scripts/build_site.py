#!/usr/bin/env python3
"""
Genera la web publicable de Pulso IT en dist/ a partir de public/ y public/data.json.

Lo que hace (sin tocar los ficheros del repositorio):
  * Sustituye __SITE_URL__ (canonical, Open Graph, JSON-LD) por la URL real.
  * Compila Tailwind a styles.css y quita el script del CDN (mejor rendimiento y
    Core Web Vitals). Si no hay Node disponible, deja el CDN tal cual.
  * Crea una página estática por servicio: estado/<id>/index.html
    ("¿Está caído X?"), pensadas para posicionar en buscadores.
  * Añade al inicio un resumen estático y el directorio de servicios.
  * Escribe sitemap.xml, robots.txt y 404.html.
  * Opcional, con variables de entorno:
      SITE_URL                  URL pública (si no, se deduce de GITHUB_REPOSITORY)
      GOOGLE_SITE_VERIFICATION  código de verificación de Google Search Console
      CF_ANALYTICS_TOKEN        token de Cloudflare Web Analytics (sin cookies)

Uso:
  python3 scripts/build_site.py --out dist
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"
TZ = ZoneInfo("Europe/Madrid")
BRAND = "Pulso IT"

STATUS = {
    "operational":    ("Operativo",     "bg-emerald-500", "text-emerald-400"),
    "maintenance":    ("Mantenimiento", "bg-sky-500",     "text-sky-400"),
    "degraded":       ("Degradado",     "bg-amber-500",   "text-amber-400"),
    "partial_outage": ("Caída parcial", "bg-orange-500",  "text-orange-400"),
    "major_outage":   ("Caído",         "bg-red-500",     "text-red-400"),
    "unknown":        ("Sin datos",     "bg-slate-400",   "text-slate-400"),
}
ANSWER = {
    "operational":    "No. {name} funciona con normalidad.",
    "maintenance":    "{name} está en mantenimiento.",
    "degraded":       "{name} funciona, pero con incidencias.",
    "partial_outage": "Sí, {name} tiene una caída parcial.",
    "major_outage":   "Sí, {name} está caído.",
    "unknown":        "No hay datos recientes de {name}.",
}


def esc(value: object) -> str:
    return html.escape(str(value or ""), quote=True)


def status(st: str) -> tuple[str, str, str]:
    return STATUS.get(st, STATUS["unknown"])


def fmt(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(TZ).strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return iso


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def resolve_site_url(arg: str | None) -> str:
    url = (arg or os.environ.get("SITE_URL") or "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not url and "/" in repo:
        owner, name = repo.split("/", 1)
        owner = owner.lower()
        url = f"https://{owner}.github.io/" if name.lower() == f"{owner}.github.io" else f"https://{owner}.github.io/{name}/"
    return url if not url or url.endswith("/") else url + "/"


def build_css(out: Path) -> bool:
    """Compila Tailwind v3 con la misma configuración que usa el CDN en desarrollo."""
    cmd = ["npx", "--yes", "tailwindcss@3.4.17",
           "-c", str(ROOT / "scripts" / "tailwind.config.cjs"),
           "-i", str(ROOT / "scripts" / "tailwind.input.css"),
           "-o", str(out / "styles.css"), "--minify"]
    try:
        subprocess.run(cmd, check=True, cwd=ROOT, capture_output=True, timeout=240)
        return (out / "styles.css").stat().st_size > 1000
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"aviso: no se pudo compilar Tailwind ({exc}); se mantiene el CDN")
        return False


TAILWIND_CDN = """<script src="https://cdn.tailwindcss.com"></script>
  <script>tailwind.config = { darkMode: 'class' };</script>"""


CSS_VERSION = "0"  # se fija en main() tras compilar styles.css
# API del Worker. workers.dev no depende del proxy de la zona (el subdominio puede ir en "solo DNS").
API_URL = (os.environ.get("PULSO_API_URL") or "https://pulso-it-cron.albaweb.workers.dev").rstrip("/")


def asset_version(path: Path) -> str:
    """Huella corta del contenido: cambia en cuanto cambia el fichero."""
    return hashlib.sha256(path.read_bytes()).hexdigest()[:10] if path.exists() else "0"


def privacy_ready() -> bool:
    return bool(os.environ.get("PRIVACY_OWNER", "").strip() and os.environ.get("PRIVACY_CONTACT", "").strip())


def privacy_page(site: str, css_ok: bool, extras: str) -> str:
    owner = esc(os.environ.get("PRIVACY_OWNER", "").strip() or "[pendiente: nombre del responsable]")
    contact = esc(os.environ.get("PRIVACY_CONTACT", "").strip() or "[pendiente: correo de contacto]")
    p = 'class="text-sm leading-relaxed text-slate-300"'
    h2 = 'class="mt-6 text-base font-semibold"'
    body = f"""    <section class="space-y-2">
      <h1 class="text-2xl font-semibold tracking-tight">Política de privacidad</h1>
      <p class="text-sm text-slate-400">Versión del 28/11/2026. Se aplica a los avisos por correo de {BRAND}.</p>
      <h2 {h2}>Responsable del tratamiento</h2>
      <p {p}>{owner}. Contacto: {contact}.</p>
      <h2 {h2}>Qué datos tratamos y para qué</h2>
      <p {p}>Si te suscribes a los avisos por correo, guardamos tu dirección de correo, los servicios y fabricantes que eliges (tu «Mi Stack»),
      los tipos de aviso que quieres recibir, las fechas de alta y confirmación y la versión de esta política que aceptaste.
      Los usamos únicamente para enviarte avisos de caídas, recuperaciones y vulnerabilidades críticas que afecten a lo que has elegido.
      No los usamos para publicidad ni los cedemos a terceros.</p>
      <p {p}>Para evitar abusos del formulario, durante una hora guardamos una huella cifrada (no reversible) de la IP desde la que te suscribes.
      No guardamos la IP en claro.</p>
      <h2 {h2}>Base legal</h2>
      <p {p}>Tu consentimiento (artículo 6.1.a del RGPD), que confirmas con el enlace que te enviamos por correo (doble confirmación).
      Puedes retirarlo en cualquier momento con el enlace de baja de cualquier aviso.</p>
      <h2 {h2}>Cuánto tiempo los conservamos</h2>
      <p {p}>Hasta que te des de baja: en ese momento se borran tu correo y tus preferencias. Las altas que no se confirman se borran
      automáticamente a las 48 horas.</p>
      <h2 {h2}>Proveedores que intervienen</h2>
      <p {p}>Cloudflare (alojamiento de la web y almacenamiento de las suscripciones), Google (envío de los correos con Google Workspace)
      y GitHub (ejecución de los procesos automáticos que generan los avisos). Actúan como encargados del tratamiento. Algunos pueden tratar
      datos fuera del Espacio Económico Europeo, en particular en Estados Unidos, con las garantías del Marco de Privacidad de Datos UE-EE. UU.
      y las cláusulas contractuales tipo de la Comisión Europea.</p>
      <h2 {h2}>Tus derechos</h2>
      <p {p}>Puedes pedir el acceso, la rectificación, la supresión, la limitación, la oposición o la portabilidad de tus datos escribiendo a {contact}.
      También puedes presentar una reclamación ante la Agencia Española de Protección de Datos (aepd.es).</p>
      <h2 {h2}>Cookies y almacenamiento local</h2>
      <p {p}>{BRAND} no usa cookies propias de publicidad ni de seguimiento. Tus preferencias del panel (Mi Stack, filtros, tema) se guardan
      solo en tu navegador (localStorage). La analítica de visitas de Cloudflare no usa cookies. Cloudflare puede usar cookies técnicas
      de seguridad para proteger la web frente a bots.</p>
    </section>"""
    return page_shell(title=f"Política de privacidad | {BRAND}", description=f"Política de privacidad de los avisos por correo de {BRAND}.",
                      canonical=f"{site}privacidad/" if site else "", site=site, depth="../", css_ok=css_ok, body=body,
                      jsonld={"@context": "https://schema.org", "@type": "WebPage", "name": "Política de privacidad"}, extras=extras)


def subscription_page(site: str, css_ok: bool, extras: str) -> str:
    """Página de confirmación y baja. Actúa con un botón (POST), no al abrir el enlace,
    para que los escáneres de enlaces del correo no confirmen ni den de baja por su cuenta."""
    body = """    <section class="space-y-4 py-6">
      <h1 id="sub-title" class="text-2xl font-semibold tracking-tight">Avisos por correo</h1>
      <p id="sub-text" class="text-slate-300">Cargando…</p>
      <button id="sub-btn" type="button" class="hidden rounded-md bg-sky-600 px-4 py-2 font-medium text-white hover:bg-sky-500 disabled:opacity-50"></button>
      <p id="sub-result" class="hidden rounded-md px-3 py-2"></p>
      <p><a class="text-sky-400 hover:underline" href="../">Volver al panel</a></p>
    </section>
    <script>
    (() => {
      const API = (document.querySelector('meta[name="pulso:api"]') || {}).content || '..';
      const q = new URLSearchParams(location.search);
      const action = q.get('accion'), token = q.get('t');
      const $ = (id) => document.getElementById(id);
      const conf = {
        confirmar: { title: 'Confirmar suscripción', text: 'Pulsa el botón para empezar a recibir los avisos de tu stack por correo.', btn: 'Confirmar suscripción', api: API + '/api/confirm' },
        baja: { title: 'Darte de baja', text: 'Pulsa el botón para dejar de recibir avisos. Se borrarán tu correo y tus preferencias.', btn: 'Darme de baja', api: API + '/api/unsubscribe' },
      }[action];
      if (!conf || !token) { $('sub-text').textContent = 'Este enlace no es válido. Si querías suscribirte, hazlo desde el icono de la campana del panel.'; return; }
      $('sub-title').textContent = conf.title;
      $('sub-text').textContent = conf.text;
      const btn = $('sub-btn');
      btn.textContent = conf.btn;
      btn.classList.remove('hidden');
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        const out = $('sub-result');
        try {
          const res = await fetch(conf.api, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ t: token }) });
          const body = await res.json().catch(() => ({}));
          out.textContent = body.message || body.error || ('Error ' + res.status);
          out.className = 'rounded-md px-3 py-2 ' + (res.ok && body.ok ? 'bg-emerald-500/10 text-emerald-300' : 'bg-red-500/10 text-red-300');
          if (res.ok && body.ok) btn.classList.add('hidden'); else btn.disabled = false;
        } catch {
          out.textContent = 'No se pudo conectar. Inténtalo de nuevo.';
          out.className = 'rounded-md bg-red-500/10 px-3 py-2 text-red-300';
          btn.disabled = false;
        }
      });
    })();
    </script>"""
    html_page = page_shell(title=f"Avisos por correo | {BRAND}", description="Confirmar o cancelar la suscripción a los avisos por correo.",
                           canonical="", site=site, depth="../", css_ok=css_ok, body=body,
                           jsonld={"@context": "https://schema.org", "@type": "WebPage"}, extras=extras)
    return html_page.replace('<meta name="robots" content="index, follow, max-image-preview:large">', '<meta name="robots" content="noindex">')


def head_extras() -> str:
    parts = []
    # Avisos por correo: el formulario solo se muestra si hay responsable y contacto
    # para la política de privacidad.
    if privacy_ready():
        parts.append('<meta name="pulso:email" content="on">')
    parts.append(f'<meta name="pulso:api" content="{esc(API_URL)}">')
    # Repositorio del workflow: la web consulta su última ejecución ("Comprobado hace X").
    if repo := os.environ.get("GITHUB_REPOSITORY", "").strip():
        parts.append(f'<meta name="pulso:repo" content="{esc(repo)}">')
    if code := os.environ.get("GOOGLE_SITE_VERIFICATION", "").strip():
        parts.append(f'<meta name="google-site-verification" content="{esc(code)}">')
    if token := os.environ.get("CF_ANALYTICS_TOKEN", "").strip():
        beacon = esc(json.dumps({"token": token}))
        parts.append(f'<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon="{beacon}"></script>')
    return "\n  ".join(parts)


# ── Páginas por servicio ─────────────────────────────────────────────────────

def service_list(data: dict) -> list[dict]:
    out = []
    for c in data.get("cloud", []):
        out.append({**c, "kind": "cloud"})
    for c in data.get("checks", []):
        out.append({**c, "kind": "check", "components": [], "incidents": []})
    return out


def page_shell(*, title: str, description: str, canonical: str, site: str, depth: str,
               css_ok: bool, body: str, jsonld: dict, extras: str) -> str:
    style = f'<link rel="stylesheet" href="{depth}styles.css?v={CSS_VERSION}">' if css_ok else TAILWIND_CDN
    canon = f'<link rel="canonical" href="{esc(canonical)}">\n  <meta property="og:url" content="{esc(canonical)}">' if site else ""
    image = f'<meta property="og:image" content="{esc(site)}og-image.png">\n  <meta name="twitter:image" content="{esc(site)}og-image.png">' if site else ""
    return f"""<!doctype html>
<html lang="es-ES" class="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <meta name="robots" content="index, follow, max-image-preview:large">
  <meta name="theme-color" content="#020617">
  {canon}
  <meta property="og:type" content="website">
  <meta property="og:locale" content="es_ES">
  <meta property="og:site_name" content="{BRAND}">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  {image}
  <meta name="twitter:card" content="summary_large_image">
  {extras}
  <link rel="icon" href="{depth}icon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="{depth}apple-touch-icon.png">
  {style}
  <script type="application/ld+json">{json.dumps(jsonld, ensure_ascii=False)}</script>
</head>
<body class="min-h-screen bg-slate-950 text-slate-200 antialiased">
  <header class="border-b border-slate-800">
    <div class="mx-auto flex max-w-4xl items-center gap-2 px-4 py-3">
      <a href="{depth}" class="flex items-center gap-2 font-semibold">
        <svg class="h-5 w-5 text-sky-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 12h4l3 8 4-16 3 8h4"/></svg>
        {BRAND}
      </a>
      <a href="{depth}" class="ml-auto rounded-md bg-sky-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-500">Abrir el panel</a>
    </div>
  </header>
  <main class="mx-auto max-w-4xl space-y-6 px-4 py-6">
{body}
  </main>
  <footer class="mx-auto max-w-4xl px-4 pb-8 text-xs text-slate-500">
    {BRAND} recoge datos públicos de las páginas de estado oficiales y comprobaciones HTTP cada 30 minutos.
    Para una incidencia que te afecta, consulta siempre también la fuente oficial.
  </footer>
</body>
</html>
"""


def service_page(svc: dict, data: dict, site: str, css_ok: bool, extras: str, related: list[dict]) -> tuple[str, str]:
    name = svc["name"]
    short = re.sub(r"\s*\(.*?\)", "", name).strip() or name  # "IONOS (hosting…)" -> "IONOS"
    st = svc.get("status", "unknown")
    label, dot, text = status(st)
    updated = fmt(data.get("generated_at"))
    path = f"estado/{slugify(svc['id'])}/"
    canonical = f"{site}{path}" if site else ""
    answer = ANSWER.get(st, ANSWER["unknown"]).format(name=short)
    title = f"¿Está caído {short}? Estado hoy | {BRAND}"
    description = (f"{answer} Estado de {name} comprobado el {updated} (hora peninsular), "
                   f"con sus incidencias abiertas y el historial de los últimos 7 días.")[:300]

    comps = "".join(
        f'<li class="flex items-center gap-2 rounded-md border border-slate-800 px-3 py-2">'
        f'<span class="h-2 w-2 shrink-0 rounded-full {status(c["status"])[1]}"></span>'
        f'<span class="min-w-0 flex-1">{esc(c["name"])}</span>'
        f'<span class="text-xs {status(c["status"])[2]}">{status(c["status"])[0]}</span></li>'
        for c in svc.get("components", []))
    incidents = "".join(
        f'<li class="rounded-md border border-slate-800 px-3 py-2"><a class="hover:underline" href="{esc(i.get("url"))}" rel="noopener nofollow">{esc(i.get("title"))}</a>'
        f'<span class="text-slate-500"> · {esc(i.get("status"))}</span></li>'
        for i in svc.get("incidents", []) if str(i.get("url", "")).startswith("http"))
    events = [e for e in data.get("history", []) if e.get("svc") == svc["id"]]
    history = "".join(
        f'<li class="flex flex-wrap gap-x-3 rounded-md border border-slate-800 px-3 py-2">'
        f'<span class="{status(e["status"])[2]}">{status(e["status"])[0]}</span>'
        f'<span class="font-mono text-xs text-slate-400">{fmt(e["start"])} → {fmt(e["end"]) if e.get("end") else "en curso"}</span>'
        f'<span class="text-slate-500">{esc(e.get("detail"))}</span></li>'
        for e in events)
    check_info = ""
    if svc["kind"] == "check":
        code = f"HTTP {svc['http_code']}" if svc.get("http_code") else "sin respuesta"
        lat = f" · {svc['latency_ms']} ms" if svc.get("latency_ms") is not None else ""
        check_info = (f'<p class="text-sm text-slate-400">Comprobación HTTP de <span class="font-mono">{esc(svc.get("url"))}</span>: '
                      f'{code}{lat}{(" · " + esc(svc["detail"])) if svc.get("detail") else ""}.</p>')
    official = (f'<a class="text-sky-400 hover:underline" href="{esc(svc.get("url"))}" rel="noopener nofollow">'
                f'{"Web del servicio" if svc["kind"] == "check" else "Página de estado oficial"}</a>') if svc.get("url") else ""
    rel_links = "".join(f'<li><a class="hover:underline" href="../{slugify(r["id"])}/">¿Está caído {esc(r["name"])}?</a></li>' for r in related)

    body = f"""    <nav class="text-xs text-slate-500" aria-label="Migas de pan"><a class="hover:underline" href="../../">{BRAND}</a> › Estado › {esc(name)}</nav>
    <section class="space-y-3">
      <h1 class="text-2xl font-semibold tracking-tight">¿Está caído {esc(short)}?</h1>
      {f'<p class="text-sm text-slate-400">{esc(name)}</p>' if short != name else ''}
      <p class="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-lg">
        <span class="h-3 w-3 shrink-0 rounded-full {dot}"></span><strong class="{text}">{esc(answer)}</strong>
      </p>
      <p class="text-sm text-slate-400">Estado: <strong class="{text}">{label}</strong> · comprobado el {updated} (hora peninsular) · {esc(svc.get("group", ""))}</p>
      {check_info}
      <p class="flex flex-wrap gap-4 text-sm">{official}
        <a class="text-sky-400 hover:underline" href="../../?servicios={esc(svc['id'])}">Vigilar {esc(name)} en Mi Stack</a></p>
    </section>
    {f'<section><h2 class="mb-2 text-base font-semibold">Componentes vigilados</h2><ul class="grid gap-2 sm:grid-cols-2">{comps}</ul></section>' if comps else ''}
    <section><h2 class="mb-2 text-base font-semibold">Incidencias abiertas</h2>
      {f'<ul class="space-y-2 text-sm">{incidents}</ul>' if incidents else '<p class="text-sm text-slate-400">No hay incidencias abiertas publicadas.</p>'}</section>
    <section><h2 class="mb-2 text-base font-semibold">Historial de los últimos 7 días</h2>
      {f'<ul class="space-y-2 text-sm">{history}</ul>' if history else f'<p class="text-sm text-slate-400">Sin caídas registradas para {esc(name)} desde el {fmt(data.get("history_since"))}.</p>'}</section>
    <section class="rounded-xl border border-slate-800 p-4 text-sm text-slate-400">
      <h2 class="mb-1 text-base font-semibold text-slate-200">Si {esc(name)} aparece operativo y no te funciona</h2>
      <p>Lo más probable es que el problema esté en tu lado: conexión a internet, DNS, proxy o firewall, el equipo o las credenciales.
      Prueba desde otra red (por ejemplo, datos móviles) y revisa la página de estado oficial: algunas incidencias afectan solo a una parte de los usuarios.</p>
    </section>
    {f'<section><h2 class="mb-2 text-base font-semibold">Otros servicios de {esc(svc.get("group", ""))}</h2><ul class="grid gap-1 text-sm sm:grid-cols-2">{rel_links}</ul></section>' if rel_links else ''}"""

    jsonld = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": 1, "name": BRAND, "item": site or "../../"},
        {"@type": "ListItem", "position": 2, "name": f"Estado de {name}", "item": canonical or f"../../{path}"},
    ]}
    return path, page_shell(title=title, description=description, canonical=canonical, site=site, depth="../../",
                            css_ok=css_ok, body=body, jsonld=jsonld, extras=extras)


def summary_block(data: dict, services: list[dict]) -> str:
    bad = [s for s in services if s.get("status") not in ("operational", "unknown")]
    crit = [a for a in data.get("alerts", []) if a.get("severity") == "critical"][:6]
    groups: dict[str, list[dict]] = {}
    for s in services:
        groups.setdefault(s.get("group") or "Otros", []).append(s)
    bad_html = ", ".join(f'<a class="text-sky-600 hover:underline dark:text-sky-400" href="estado/{slugify(s["id"])}/">{esc(s["name"])}</a> ({status(s["status"])[0].lower()})' for s in bad)
    crit_html = "".join(f'<li><a class="hover:underline" href="{esc(a.get("url"))}" rel="noopener nofollow">{esc(a.get("title"))}</a> <span class="text-slate-500">· {esc(a.get("source"))}</span></li>'
                        for a in crit if str(a.get("url", "")).startswith("http"))
    directory = "".join(
        f'<div><h3 class="mb-1 text-xs font-semibold text-slate-500">{esc(g)}</h3><ul class="space-y-0.5">'
        + "".join(f'<li><a class="hover:underline" href="estado/{slugify(s["id"])}/">¿Está caído {esc(s["name"])}?</a></li>' for s in items)
        + "</ul></div>" for g, items in groups.items())
    return f"""<p class="mt-3 max-w-3xl text-slate-600 dark:text-slate-400">
        Última comprobación: <strong>{fmt(data.get("generated_at"))}</strong> (hora peninsular), {len(services)} servicios vigilados.
        {f"Con incidencias: {bad_html}." if bad else "Todos los servicios vigilados funcionan con normalidad."}
      </p>
      {f'<h2 class="mt-4 text-base font-semibold">Últimas alertas críticas</h2><ul class="mt-1 max-w-3xl space-y-1">{crit_html}</ul>' if crit_html else ''}
      <h2 class="mt-5 text-base font-semibold">Estado por servicio</h2>
      <div class="mt-2 grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">{directory}</div>"""


# Rastreadores que recogen contenido para ENTRENAR modelos de IA: no aportan
# visitas. Los buscadores y los rastreadores de búsqueda con IA (OAI-SearchBot,
# ChatGPT-User, PerplexityBot…) sí pueden enlazar a la web, así que se permiten.
AI_TRAINING_BOTS = ["GPTBot", "Google-Extended", "CCBot", "ClaudeBot", "Applebot-Extended",
                    "Bytespider", "meta-externalagent"]


def robots_txt(site: str) -> str:
    blocks = ["# Buscadores y búsqueda con IA: permitidos\nUser-agent: *\nAllow: /\n",
              "# Entrenamiento de modelos de IA: no permitido"]
    blocks += [f"User-agent: {bot}\nDisallow: /\n" for bot in AI_TRAINING_BOTS]
    if site:
        blocks.append(f"Sitemap: {site}sitemap.xml\n")
    return "\n".join(blocks)


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera la web publicable de Pulso IT")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--site-url", default=None)
    parser.add_argument("--no-css", action="store_true", help="no compilar Tailwind (deja el CDN)")
    args = parser.parse_args()

    out: Path = args.out
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(PUBLIC, out)
    site = resolve_site_url(args.site_url)
    data = json.loads((PUBLIC / "data.json").read_text(encoding="utf-8"))
    services = service_list(data)
    extras = head_extras()
    css_ok = False if args.no_css else build_css(out)
    global CSS_VERSION
    CSS_VERSION = asset_version(out / "styles.css")

    # Inicio
    index = (out / "index.html").read_text(encoding="utf-8")
    if site:
        index = index.replace("__SITE_URL__", site)
    else:  # sin URL conocida: fuera las etiquetas que la necesitan
        index = re.sub(r"\n\s*<[^>\n]*__SITE_URL__[^>\n]*>", "", index).replace("__SITE_URL__", "./")
    if css_ok:
        index = re.sub(r"<!-- tailwind:start.*?<!-- tailwind:end -->", '<link rel="stylesheet" href="styles.css">', index, flags=re.S)
    index = index.replace("<!-- build:head -->", extras)
    # Evita mezclar HTML nuevo con JS/CSS antiguo en la caché del navegador (las zonas
    # de Cloudflare suelen forzar un "Browser Cache TTL" de horas): cada versión de
    # app.js y styles.css se pide con una URL distinta.
    index = index.replace('src="app.js"', f'src="app.js?v={asset_version(out / "app.js")}"')
    index = index.replace('href="styles.css"', f'href="styles.css?v={asset_version(out / "styles.css")}"')
    index = index.replace("<!-- build:summary -->", summary_block(data, services))
    (out / "index.html").write_text(index, encoding="utf-8")

    # Páginas por servicio
    by_group: dict[str, list[dict]] = {}
    for s in services:
        by_group.setdefault(s.get("group", ""), []).append(s)
    paths = []
    for s in services:
        related = [r for r in by_group.get(s.get("group", ""), []) if r["id"] != s["id"]][:12]
        path, page = service_page(s, data, site, css_ok, extras, related)
        (out / path).mkdir(parents=True, exist_ok=True)
        (out / path / "index.html").write_text(page, encoding="utf-8")
        paths.append(path)

    # Privacidad y suscripción
    for path, page in (("privacidad/", privacy_page(site, css_ok, extras)), ("suscripcion/", subscription_page(site, css_ok, extras))):
        (out / path).mkdir(parents=True, exist_ok=True)
        (out / path / "index.html").write_text(page, encoding="utf-8")

    # 404
    body404 = """    <section class="space-y-3 py-10 text-center"><h1 class="text-2xl font-semibold">Página no encontrada</h1>
      <p class="text-slate-400">Puede que ese servicio ya no se vigile.</p>
      <p><a class="text-sky-400 hover:underline" href="./">Volver al panel</a></p></section>"""
    (out / "404.html").write_text(page_shell(title=f"Página no encontrada | {BRAND}", description="Página no encontrada.",
                                             canonical="", site="", depth=site or "./", css_ok=css_ok, body=body404,
                                             jsonld={"@context": "https://schema.org", "@type": "WebPage"}, extras="")
                                  .replace('<meta name="robots" content="index, follow, max-image-preview:large">',
                                           '<meta name="robots" content="noindex">'), encoding="utf-8")

    # sitemap y robots
    lastmod = (data.get("generated_at") or "")[:10]
    if site:
        urls = [(site, "1.0")] + [(f"{site}{p}", "0.7") for p in paths] + [(f"{site}privacidad/", "0.2")]
        sitemap = "\n".join(f"  <url><loc>{esc(u)}</loc><lastmod>{lastmod}</lastmod><changefreq>hourly</changefreq><priority>{pr}</priority></url>"
                            for u, pr in urls)
        (out / "sitemap.xml").write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{sitemap}\n</urlset>\n', encoding="utf-8")
    (out / "robots.txt").write_text(robots_txt(site), encoding="utf-8")

    print(f"Web generada en {out}: {len(paths)} páginas de servicio · CSS compilado: {'sí' if css_ok else 'no (CDN)'} · URL: {site or '(relativa)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
