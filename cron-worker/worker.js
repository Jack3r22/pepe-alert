/**
 * Pulso IT · Worker de Cloudflare
 *
 * 1) Cron fiable: lanza el workflow "update.yml" por la API de GitHub cada 30 min
 *    (el cron de GitHub Actions es de "mejor esfuerzo" y pasa horas sin ejecutarse).
 * 2) API de avisos por correo (ruta pulsoit.galgo-node.win/api/*):
 *      POST /api/subscribe     alta (queda pendiente hasta confirmar por correo)
 *      POST /api/confirm       confirma con el token del correo
 *      POST /api/unsubscribe   baja con un clic (también vale como List-Unsubscribe-Post)
 *      GET  /api/internal/...  solo para GitHub Actions, con token (Bearer)
 *    Los correos los envía GitHub Actions (SMTP de Google Workspace); este Worker
 *    solo guarda las suscripciones en KV y lanza el workflow "mail.yml".
 *
 * Configuración del Worker:
 *   GITHUB_REPO     texto   "usuario/repositorio"
 *   SITE_URL        texto   "https://pulsoit.galgo-node.win"
 *   GITHUB_TOKEN    secreto token fine-grained con "Actions: Read and write" en el repo
 *   INTERNAL_TOKEN  secreto token aleatorio compartido con GitHub (secret PULSO_API_TOKEN)
 *   SUBS            KV      espacio "pulso-it-suscripciones"
 * Cron Trigger: "7,37 * * * *"
 */

const POLICY_VERSION = '2026-11-28';
const PENDING_TTL = 48 * 3600;          // un alta sin confirmar caduca a las 48 h
const RL_IP = { max: 5, ttl: 3600 };    // máx. 5 altas por IP y hora
const RL_ADDR = { max: 3, ttl: 86400 }; // máx. 3 correos de confirmación por dirección y día
const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const TAG_RE = /^[\p{L}\p{N} ./+&()·-]{1,64}$/u;

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(dispatch(env, 'update.yml', { cron: 'true' }));
  },

  async fetch(request, env) {
    const res = await route(request, env);
    return withCors(request, env, res);
  },
};

// La web llama a la API desde otro origen (workers.dev) cuando el subdominio va en
// "solo DNS" hacia Cloudflare Pages: se permite solo desde los orígenes de Pulso IT.
function allowedOrigin(request, env) {
  const origin = request.headers.get('Origin') || '';
  const site = (env.SITE_URL || '').replace(/\/+$/, '');
  return origin && (origin === site || /^https:\/\/([a-z0-9-]+\.)?pulso-it\.pages\.dev$/.test(origin)) ? origin : '';
}

function withCors(request, env, res) {
  const origin = allowedOrigin(request, env);
  if (!origin) return res;
  const h = new Headers(res.headers);
  h.set('Access-Control-Allow-Origin', origin);
  h.set('Vary', 'Origin');
  return new Response(res.body, { status: res.status, headers: h });
}

async function route(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');
    if (request.method === 'OPTIONS') {
      if (!allowedOrigin(request, env) || path.startsWith('/api/internal/')) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: {
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Max-Age': '86400',
      } });
    }
    try {
      if (path === '/api/subscribe' && request.method === 'POST') return await subscribe(request, env);
      if (path === '/api/confirm' && request.method === 'POST') return await confirm(request, env);
      if (path === '/api/unsubscribe' && request.method === 'POST') return await unsubscribe(request, url, env);
      if (path.startsWith('/api/internal/')) return await internal(request, path, env);
      return json({ ok: false, error: 'No encontrado' }, 404);
    } catch (err) {
      console.error('Error en', path, err?.stack || err);
      return json({ ok: false, error: 'Error interno. Inténtalo de nuevo más tarde.' }, 500);
    }
}

// ── Utilidades ───────────────────────────────────────────────────────────────
function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomToken() {
  const b = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function rateLimited(env, key, { max, ttl }) {
  const n = Number(await env.SUBS.get(key)) || 0;
  if (n >= max) return true;
  await env.SUBS.put(key, String(n + 1), { expirationTtl: ttl });
  return false;
}

async function readBody(request) {
  const type = request.headers.get('Content-Type') || '';
  if (type.includes('application/json')) return await request.json();
  if (type.includes('form')) return Object.fromEntries(await request.formData());
  return {};
}

async function dispatch(env, workflow, inputs) {
  if (!env.GITHUB_REPO || !env.GITHUB_TOKEN) {
    console.error('Faltan GITHUB_REPO o GITHUB_TOKEN en la configuración del Worker');
    return false;
  }
  const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/${workflow}/dispatches`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'pulso-it-worker',
    },
    body: JSON.stringify({ ref: env.GITHUB_REF || 'main', inputs }),
  });
  if (res.status !== 204) console.error(`GitHub (${workflow}) respondió ${res.status}: ${await res.text()}`);
  return res.status === 204;
}

// ── Alta ─────────────────────────────────────────────────────────────────────
async function subscribe(request, env) {
  const body = await readBody(request);
  if (body.website) return json({ ok: true, message: 'Revisa tu correo para confirmar la suscripción.' }); // trampa para bots

  const email = String(body.email || '').trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return json({ ok: false, error: 'Escribe un correo válido.' }, 400);
  }
  if (body.consent !== true && body.consent !== 'true' && body.consent !== 'on') {
    return json({ ok: false, error: 'Tienes que aceptar la política de privacidad.' }, 400);
  }
  const services = [...new Set((Array.isArray(body.services) ? body.services : []).map(String))].filter((s) => ID_RE.test(s)).slice(0, 150);
  const tags = [...new Set((Array.isArray(body.tags) ? body.tags : []).map(String))].filter((t) => TAG_RE.test(t)).slice(0, 100);
  const p = body.prefs || {};
  const prefs = { down: p.down !== false, recovered: p.recovered !== false, cve: p.cve !== false };
  if (!prefs.down && !prefs.cve) return json({ ok: false, error: 'Elige al menos un tipo de aviso.' }, 400);

  const ip = request.headers.get('CF-Connecting-IP') || 'desconocida';
  const id = (await sha256(email)).slice(0, 32);
  if (await rateLimited(env, `rl:ip:${await sha256(ip)}`, RL_IP)) {
    return json({ ok: false, error: 'Demasiados intentos desde tu conexión. Prueba dentro de una hora.' }, 429);
  }
  if (await rateLimited(env, `rl:addr:${id}`, RL_ADDR)) {
    return json({ ok: false, error: 'Ya hemos enviado varios correos de confirmación a esa dirección hoy. Revisa la carpeta de spam.' }, 429);
  }

  const token = randomToken();
  const pending = { email, services, tags, prefs, token, created: new Date().toISOString(), policy: POLICY_VERSION };
  await env.SUBS.put(`pend:${id}`, JSON.stringify(pending), { expirationTtl: PENDING_TTL });
  await env.SUBS.put(`tok:${token}`, id, { expirationTtl: PENDING_TTL });

  const sent = await dispatch(env, 'mail.yml', { accion: 'confirmar', id });
  if (!sent) return json({ ok: false, error: 'No se pudo enviar el correo de confirmación. Inténtalo más tarde.' }, 502);
  return json({ ok: true, message: 'Te hemos enviado un correo para confirmar la suscripción. Puede tardar un par de minutos; revisa también la carpeta de spam.' });
}

// ── Confirmación ─────────────────────────────────────────────────────────────
async function confirm(request, env) {
  const { t } = await readBody(request);
  const id = t && (await env.SUBS.get(`tok:${t}`));
  const raw = id && (await env.SUBS.get(`pend:${id}`));
  if (!raw) return json({ ok: false, error: 'El enlace no es válido o ha caducado (48 h). Vuelve a suscribirte desde el panel.' }, 410);
  const pend = JSON.parse(raw);
  const old = JSON.parse((await env.SUBS.get(`sub:${id}`)) || 'null');
  const unsub = old?.unsub || randomToken();
  const sub = {
    email: pend.email, services: pend.services, tags: pend.tags, prefs: pend.prefs,
    unsub, created: old?.created || pend.created, confirmed: new Date().toISOString(), policy: pend.policy,
  };
  await env.SUBS.put(`sub:${id}`, JSON.stringify(sub), { metadata: { active: true } });
  await env.SUBS.put(`unsub:${unsub}`, id);
  await env.SUBS.delete(`pend:${id}`);
  await env.SUBS.delete(`tok:${t}`);
  return json({ ok: true, message: old ? 'Preferencias actualizadas.' : 'Suscripción confirmada. Recibirás avisos de tu stack.' });
}

// ── Baja ─────────────────────────────────────────────────────────────────────
async function unsubscribe(request, url, env) {
  // Desde la página de baja llega {t}; desde un cliente de correo (RFC 8058), ?t= en la URL.
  let t = url.searchParams.get('t');
  if (!t) t = (await readBody(request)).t;
  const id = t && (await env.SUBS.get(`unsub:${t}`));
  if (id) {
    await env.SUBS.delete(`sub:${id}`);
    await env.SUBS.delete(`unsub:${t}`);
    await env.SUBS.delete(`pend:${id}`);
  }
  // Misma respuesta exista o no, para no revelar qué direcciones están suscritas.
  return json({ ok: true, message: 'Te has dado de baja. Hemos borrado tu correo y tus preferencias.' });
}

// ── API interna (GitHub Actions) ─────────────────────────────────────────────
async function internal(request, path, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!env.INTERNAL_TOKEN || !safeEqual(auth, `Bearer ${env.INTERNAL_TOKEN}`)) {
    return json({ ok: false, error: 'No autorizado' }, 401);
  }
  const m = path.match(/^\/api\/internal\/pending\/([a-f0-9]{32})$/);
  if (m) {
    const raw = await env.SUBS.get(`pend:${m[1]}`);
    if (!raw) return json({ ok: false, error: 'No existe o ha caducado' }, 404);
    const p = JSON.parse(raw);
    return json({ ok: true, email: p.email, token: p.token, services: p.services.length, tags: p.tags.length });
  }
  if (path === '/api/internal/subscribers') {
    const subs = [];
    let cursor;
    do {
      const page = await env.SUBS.list({ prefix: 'sub:', cursor });
      for (const k of page.keys) {
        const raw = await env.SUBS.get(k.name);
        if (raw) {
          const s = JSON.parse(raw);
          subs.push({ email: s.email, services: s.services, tags: s.tags, prefs: s.prefs, unsub: s.unsub });
        }
      }
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
    return json({ ok: true, subscribers: subs });
  }
  return json({ ok: false, error: 'No encontrado' }, 404);
}
