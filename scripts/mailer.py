#!/usr/bin/env python3
"""
Envío de correos de Pulso IT (SMTP de Google Workspace) desde GitHub Actions.

  python scripts/mailer.py confirmar --id <id>
      Correo de confirmación de un alta pendiente (lo lanza el Worker vía mail.yml).

  python scripts/mailer.py avisos --prev /tmp/prev-data.json --new public/data.json
      Compara dos versiones de data.json y manda a cada suscriptor un resumen con
      lo que ha cambiado en SU stack: caídas, recuperaciones y CVE críticos nuevos.

Variables de entorno (secrets de GitHub):
  SMTP_USER       cuenta de Google Workspace que envía (p. ej. alertas@tudominio)
  SMTP_PASSWORD   contraseña de aplicación de esa cuenta
  PULSO_API_TOKEN token compartido con el Worker (INTERNAL_TOKEN)
Opcionales: SMTP_FROM, SITE_URL, PULSO_API_URL

PRIVACIDAD: el repositorio y sus logs son públicos. Este script nunca imprime
direcciones de correo; solo recuentos.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import smtplib
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from zoneinfo import ZoneInfo

import requests

SITE_URL = (os.environ.get("SITE_URL") or "https://pulsoit.galgo-node.win/").rstrip("/") + "/"
# URL workers.dev: no pasa por el Bot Fight Mode de la zona (llamadas de máquina).
API_URL = (os.environ.get("PULSO_API_URL") or "https://pulso-it-cron.albaweb.workers.dev").rstrip("/")
TZ = ZoneInfo("Europe/Madrid")
DOWN = {"major_outage", "partial_outage"}
STATUS_ES = {"operational": "operativo", "degraded": "degradado", "partial_outage": "caída parcial",
             "major_outage": "caído", "maintenance": "en mantenimiento", "unknown": "sin datos"}
FRESH_HOURS = 48


def fmt(iso: str | None) -> str:
    if not iso:
        return "—"
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(TZ).strftime("%d/%m/%Y %H:%M")


def api(path: str) -> dict:
    token = os.environ.get("PULSO_API_TOKEN", "")
    r = requests.get(f"{API_URL}{path}", headers={"Authorization": f"Bearer {token}", "User-Agent": "pulso-it-mailer"}, timeout=20)
    r.raise_for_status()
    return r.json()


def smtp_ready() -> bool:
    missing = [v for v in ("SMTP_USER", "SMTP_PASSWORD", "PULSO_API_TOKEN") if not os.environ.get(v)]
    if missing:
        print(f"Correo desactivado: faltan los secrets {', '.join(missing)}")
        return False
    return True


def build_message(to: str, subject: str, text: str, html_body: str, unsub_token: str | None = None) -> EmailMessage:
    user = os.environ["SMTP_USER"]
    msg = EmailMessage()
    msg["From"] = os.environ.get("SMTP_FROM") or formataddr(("Pulso IT", user))
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=user.split("@")[-1])
    if unsub_token:
        # Baja con un clic desde el propio cliente de correo (RFC 8058).
        msg["List-Unsubscribe"] = f"<{API_URL}/api/unsubscribe?t={unsub_token}>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    return msg


def send(messages: list[EmailMessage]) -> int:
    if not messages:
        return 0
    sent = 0
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as s:
        s.starttls()
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        for m in messages:
            try:
                s.send_message(m)
                sent += 1
            except smtplib.SMTPException as exc:
                print(f"Un envío falló: {type(exc).__name__}")  # sin la dirección
    return sent


def html_page(title: str, inner: str, unsub_link: str | None) -> str:
    foot = (f'<p style="font-size:12px;color:#64748b">Recibes este correo porque te suscribiste a los avisos de Pulso IT. '
            f'<a href="{html.escape(unsub_link)}" style="color:#64748b">Darme de baja</a> · '
            f'<a href="{SITE_URL}privacidad/" style="color:#64748b">Privacidad</a></p>') if unsub_link else ""
    return f"""<!doctype html><html lang="es"><body style="margin:0;background:#f1f5f9;font-family:Segoe UI,Roboto,Arial,sans-serif;color:#0f172a">
<div style="max-width:600px;margin:0 auto;padding:24px">
<p style="font-weight:700;font-size:18px;margin:0 0 16px"><span style="color:#0284c7">⟋⟍</span> Pulso IT</p>
<div style="background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px">
<h1 style="font-size:18px;margin:0 0 12px">{html.escape(title)}</h1>{inner}</div>{foot}</div></body></html>"""


# ── Confirmación ─────────────────────────────────────────────────────────────
def cmd_confirmar(args) -> int:
    if not smtp_ready():
        return 1
    try:
        p = api(f"/api/internal/pending/{args.id}")
    except requests.HTTPError as exc:
        print(f"Alta no encontrada o caducada ({exc.response.status_code})")
        return 0
    link = f"{SITE_URL}suscripcion/?accion=confirmar&t={p['token']}"
    scope = (f"{p['services']} servicio(s)" if p["services"] else "todos los servicios") + " y " + \
            (f"{p['tags']} fabricante(s)" if p["tags"] else "todos los CVE críticos")
    text = (f"Hola:\n\nAlguien (esperamos que tú) ha pedido recibir los avisos de Pulso IT en esta dirección, "
            f"para {scope}.\n\nPara confirmarlo, abre este enlace y pulsa «Confirmar» (caduca en 48 horas):\n{link}\n\n"
            f"Si no lo has pedido tú, ignora este correo: no te enviaremos nada más.\n\nPulso IT · {SITE_URL}")
    inner = (f"<p>Alguien (esperamos que tú) ha pedido recibir los avisos de Pulso IT en esta dirección, para {html.escape(scope)}.</p>"
             f'<p><a href="{html.escape(link)}" style="display:inline-block;background:#0284c7;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Confirmar suscripción</a></p>'
             f'<p style="font-size:13px;color:#475569">El enlace caduca en 48 horas. Si no lo has pedido tú, ignora este correo: no te enviaremos nada más.</p>')
    n = send([build_message(p["email"], "Confirma tu suscripción a Pulso IT", text, html_page("Confirma tu suscripción", inner, None))])
    print(f"Correos de confirmación enviados: {n}")
    return 0 if n else 1


# ── Avisos ───────────────────────────────────────────────────────────────────
def services_of(data: dict) -> dict[str, dict]:
    out = {c["id"]: {**c, "kind": "cloud"} for c in data.get("cloud", [])}
    out.update({c["id"]: {**c, "kind": "check"} for c in data.get("checks", [])})
    return out


def is_fresh(alert: dict, now: datetime) -> bool:
    try:
        pub = datetime.fromisoformat(alert["published"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    return (now - pub).total_seconds() < FRESH_HOURS * 3600


def changes_for(sub: dict, prev: dict, new: dict, now: datetime) -> list[dict]:
    want = set(sub.get("services") or [])
    tags = set(sub.get("tags") or [])
    prefs = sub.get("prefs") or {}
    before, after = services_of(prev), services_of(new)
    items = []
    for sid, svc in after.items():
        if want and sid not in want:
            continue
        old = (before.get(sid) or {}).get("status")
        st = svc.get("status")
        if not old or st == "unknown" or old == "unknown":
            continue
        if prefs.get("down", True) and st in DOWN and old not in DOWN:
            detail = (svc.get("incidents") or [{}])[0].get("title") or svc.get("detail") or svc.get("description") or ""
            items.append({"kind": "down", "title": f"{svc['name']}: {STATUS_ES.get(st, st)}", "detail": detail,
                          "url": f"{SITE_URL}estado/{sid}/"})
        elif prefs.get("recovered", True) and st == "operational" and old in DOWN:
            items.append({"kind": "recovered", "title": f"{svc['name']}: recuperado", "detail": "Vuelve a estar operativo.",
                          "url": f"{SITE_URL}estado/{sid}/"})
    if prefs.get("cve", True):
        seen = {a["id"] for a in prev.get("alerts", [])}
        for a in new.get("alerts", []):
            if a["id"] in seen or a.get("severity") != "critical" or not is_fresh(a, now):
                continue
            if tags and not tags.intersection(a.get("tags", [])):
                continue
            items.append({"kind": "cve", "title": a["title"],
                          "detail": f"{a.get('source', '')} · {', '.join(a.get('cves', [])[:3])}".strip(" ·"),
                          "url": a.get("url") or SITE_URL})
    return items


def cmd_avisos(args) -> int:
    try:
        prev = json.load(open(args.prev, encoding="utf-8"))
        new = json.load(open(args.new, encoding="utf-8"))
    except (OSError, ValueError):
        print("No hay versión anterior de data.json con la que comparar: no se envían avisos")
        return 0
    if prev.get("is_sample") or prev.get("generated_at") == new.get("generated_at"):
        print("Sin cambios que avisar")
        return 0
    if not smtp_ready():
        return 0
    subs = api("/api/internal/subscribers").get("subscribers", [])
    now = datetime.now(timezone.utc)
    icons = {"down": "🔴", "recovered": "🟢", "cve": "🛡️"}
    messages = []
    for sub in subs:
        items = changes_for(sub, prev, new, now)
        if not items:
            continue
        unsub_link = f"{SITE_URL}suscripcion/?accion=baja&t={sub['unsub']}"
        downs = [i for i in items if i["kind"] == "down"]
        subject = (f"[Pulso IT] Caída: {downs[0]['title'].split(':')[0]}" if len(items) == 1 and downs
                   else f"[Pulso IT] {items[0]['title'][:80]}" if len(items) == 1
                   else f"[Pulso IT] {len(items)} avisos de tu stack")
        text = "\n\n".join(f"{icons[i['kind']]} {i['title']}\n{i['detail']}\n{i['url']}" for i in items)
        text += f"\n\nComprobado el {fmt(new.get('generated_at'))} (hora peninsular).\nPanel: {SITE_URL}\nDarme de baja: {unsub_link}"
        inner = "".join(
            f'<div style="border-top:1px solid #e2e8f0;padding:10px 0"><p style="margin:0;font-weight:600">{icons[i["kind"]]} '
            f'<a href="{html.escape(i["url"])}" style="color:#0f172a">{html.escape(i["title"])}</a></p>'
            f'<p style="margin:4px 0 0;font-size:13px;color:#475569">{html.escape(i["detail"])}</p></div>' for i in items)
        inner += (f'<p style="font-size:13px;color:#475569;margin-top:12px">Comprobado el {fmt(new.get("generated_at"))} (hora peninsular). '
                  f'<a href="{SITE_URL}">Abrir el panel</a></p>')
        messages.append(build_message(sub["email"], subject, text, html_page("Novedades en tu stack", inner, unsub_link), sub["unsub"]))
    n = send(messages)
    print(f"Suscriptores: {len(subs)} · con novedades: {len(messages)} · enviados: {n}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Correos de Pulso IT")
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("confirmar")
    c.add_argument("--id", required=True)
    a = sp.add_parser("avisos")
    a.add_argument("--prev", required=True)
    a.add_argument("--new", required=True)
    args = ap.parse_args()
    if args.cmd == "confirmar" and not (len(args.id) == 32 and all(ch in "0123456789abcdef" for ch in args.id)):
        print("Identificador no válido")
        return 1
    return cmd_confirmar(args) if args.cmd == "confirmar" else cmd_avisos(args)


if __name__ == "__main__":
    sys.exit(main())
