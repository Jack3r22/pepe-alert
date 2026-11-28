/* Pulso IT — frontend sin dependencias.
 * Lee data.json (generado por scripts/update_data.py) y pinta el panel.
 * Todo el texto externo se inserta con textContent: nada de innerHTML con
 * datos de feeds (evita XSS si una fuente publicase HTML malicioso).
 *
 * Preferencias del técnico (solo en su navegador, localStorage):
 *   - Mi Stack: servicios y fabricantes que usa. También viaja en la URL
 *     (?servicios=…&cve=…) para poder compartirlo con el equipo.
 *   - Filtros, tema y avisos de escritorio.
 */
(() => {
  'use strict';

  const DATA_URL = 'data.json';
  // Las comprobaciones se lanzan a los :07 y :37 (Worker de Cloudflare) y tardan
  // unos 2-3 min entre ejecutarse y desplegarse. La página se recarga justo después.
  const CHECK_MINUTES = [7, 37];
  const CHECK_DELAY_MIN = 4;
  const FALLBACK_REFRESH_MS = 10 * 60 * 1000;
  const NEW_HOURS = 24;
  const TZ = 'Europe/Madrid';
  const LS = {
    filters: 'filters.v1', theme: 'theme', stack: 'stack.v1', notify: 'notify.v1',
    lastStatus: 'lastStatus.v1', notifiedCves: 'notifiedCves.v1',
  };
  const BASE_TITLE = document.title;
  const IS_BOT = /bot|crawl|spider|slurp|lighthouse|headless/i.test(navigator.userAgent);
  const URL_SERVICES = 'servicios';
  const URL_TAGS = 'cve';

  // ── Diccionarios de presentación ──────────────────────────────────────────
  const STATUS = {
    operational:    { label: 'Operativo',     dot: 'bg-emerald-500', text: 'text-emerald-600 dark:text-emerald-400', pill: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 ring-emerald-500/30', fav: '#10b981' },
    maintenance:    { label: 'Mantenimiento', dot: 'bg-sky-500',     text: 'text-sky-600 dark:text-sky-400',         pill: 'bg-sky-500/10 text-sky-600 dark:text-sky-400 ring-sky-500/30',                 fav: '#0ea5e9' },
    degraded:       { label: 'Degradado',     dot: 'bg-amber-500',   text: 'text-amber-600 dark:text-amber-400',     pill: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 ring-amber-500/30',         fav: '#f59e0b' },
    partial_outage: { label: 'Caída parcial', dot: 'bg-orange-500',  text: 'text-orange-600 dark:text-orange-400',   pill: 'bg-orange-500/10 text-orange-600 dark:text-orange-400 ring-orange-500/30',     fav: '#f97316' },
    major_outage:   { label: 'Caído',         dot: 'bg-red-500',     text: 'text-red-600 dark:text-red-400',         pill: 'bg-red-500/10 text-red-600 dark:text-red-400 ring-red-500/30',                 fav: '#ef4444' },
    unknown:        { label: 'Sin datos',     dot: 'bg-slate-400',   text: 'text-slate-500',                         pill: 'bg-slate-500/10 text-slate-500 ring-slate-500/30',                             fav: '#64748b' },
  };
  const STATUS_ORDER = ['major_outage', 'partial_outage', 'degraded', 'maintenance', 'unknown', 'operational'];
  const DOWN = new Set(['major_outage', 'partial_outage']);
  const OVERALL_LABEL = {
    operational: 'Todo operativo', maintenance: 'Mantenimiento en curso', degraded: 'Servicios degradados',
    partial_outage: 'Caída parcial', major_outage: 'Servicios caídos', unknown: 'Sin datos',
  };
  const SEV = {
    critical: { label: 'Crítica', badge: 'bg-red-600 text-white',                                  border: 'border-l-red-500' },
    high:     { label: 'Alta',    badge: 'bg-orange-500 text-white',                               border: 'border-l-orange-500' },
    medium:   { label: 'Media',   badge: 'bg-amber-400 text-slate-900',                            border: 'border-l-amber-400' },
    low:      { label: 'Baja',    badge: 'bg-slate-300 text-slate-800 dark:bg-slate-700 dark:text-slate-100', border: 'border-l-slate-400' },
    info:     { label: 'Info',    badge: 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300', border: 'border-l-slate-300 dark:border-l-slate-700' },
  };
  const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

  // ── Estado ────────────────────────────────────────────────────────────────
  let data = null;
  const filters = Object.assign(
    { sev: '', src: '', q: '', pyme: false, kev: false, fresh: false, cloudBad: false },
    readLS(LS.filters, {}),
  );
  const stack = { enabled: false, services: new Set(), tags: new Set() };
  const notifyCfg = Object.assign(
    { enabled: false, down: true, degraded: false, recovered: true, cve: true },
    readLS(LS.notify, {}),
  );
  let showAllAlerts = false;
  let focusAlertId = null;
  const ALERTS_PAGE = 25;

  // ── Utilidades ────────────────────────────────────────────────────────────
  function readLS(key, fallback) {
    try { const v = localStorage.getItem(key); return v === null ? fallback : JSON.parse(v); } catch { return fallback; }
  }
  function writeLS(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* modo privado, etc. */ }
  }
  // Si falta un elemento (p. ej. HTML de otra versión en la caché del navegador),
  // se devuelve un nodo inerte en lugar de null para que el panel no se caiga entero.
  const $ = (id) => document.getElementById(id) || (console.warn(`Falta #${id}`), document.createElement('div'));

  /** Crea un elemento de forma segura. children: string | Node | array. */
  function h(tag, attrs = {}, children = []) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style') el.style.cssText = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of [].concat(children)) {
      if (c === null || c === undefined || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  const safeHref = (u) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);
  const extLink = (href, cls, children) => {
    const ok = safeHref(href);
    return ok ? h('a', { href: ok, target: '_blank', rel: 'noopener noreferrer', class: cls }, children) : h('span', { class: cls }, children);
  };
  const icon = (d, cls = 'h-3.5 w-3.5') => {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2'); svg.setAttribute('class', cls); svg.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path'); p.setAttribute('d', d); svg.append(p);
    return svg;
  };
  const ICON_COPY = 'M9 9h10v12H9zM5 15H4V3h12v1';
  const ICON_SHARE = 'M4 12v7a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-7M16 6l-4-4-4 4M12 2v13';

  const fmtAbs = new Intl.DateTimeFormat('es-ES', { timeZone: TZ, dateStyle: 'short', timeStyle: 'short' });
  const fmtTime = new Intl.DateTimeFormat('es-ES', { timeZone: TZ, hour: '2-digit', minute: '2-digit' });
  const fmtDay = new Intl.DateTimeFormat('es-ES', { timeZone: TZ, weekday: 'short', day: 'numeric' });
  const fmtRel = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });
  const toDate = (iso) => { const d = iso ? new Date(iso) : null; return d && !isNaN(d) ? d : null; };
  function abs(iso) { const d = toDate(iso); return d ? fmtAbs.format(d) : '—'; }
  function rel(iso) {
    const d = toDate(iso);
    if (!d) return '—';
    const s = Math.round((d - Date.now()) / 1000);
    const a = Math.abs(s);
    if (a < 60) return 'ahora mismo';
    if (a < 3600) return fmtRel.format(Math.round(s / 60), 'minute');
    if (a < 86400) return fmtRel.format(Math.round(s / 3600), 'hour');
    return fmtRel.format(Math.round(s / 86400), 'day');
  }
  /** Duración compacta: "45 min", "2 h 10 min", "1 d 3 h". */
  function fmtDuration(ms) {
    const m = Math.max(0, Math.round(ms / 60000));
    if (m < 60) return `${m} min`;
    if (m < 1440) return `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}`;
    return `${Math.floor(m / 1440)} d${Math.floor((m % 1440) / 60) ? ` ${Math.floor((m % 1440) / 60)} h` : ''}`;
  }
  const dur = (iso) => { const d = toDate(iso); return d ? fmtDuration(Date.now() - d) : ''; };
  const ageHours = (iso) => { const d = toDate(iso); return d ? (Date.now() - d) / 3_600_000 : Infinity; };
  const worst = (list) => list.reduce((w, s) => (STATUS_ORDER.indexOf(s) < STATUS_ORDER.indexOf(w) ? s : w), 'operational');

  /** Alerta publicada en las últimas 24 h. Las fechas sin hora (KEV) cuentan hasta el final del día siguiente. */
  function isFresh(a) {
    const d = toDate(a.published);
    if (!d) return false;
    const dateOnly = d.getUTCHours() === 0 && d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0;
    return ageHours(a.published) < (dateOnly ? NEW_HOURS * 2 : NEW_HOURS);
  }

  function toast(text, kind = 'ok') {
    const cls = kind === 'error'
      ? 'bg-red-600 text-white'
      : 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900';
    const t = h('div', { class: `pointer-events-auto rounded-lg px-4 py-2 text-sm shadow-lg ${cls}`, role: 'status' }, text);
    $('toasts').append(t);
    setTimeout(() => t.remove(), 2800);
  }

  async function copyText(text, okMsg = 'Copiado al portapapeles') {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg);
      return;
    } catch { /* sin permiso: método clásico */ }
    const ta = h('textarea', { class: 'fixed -left-[9999px] top-0', readonly: true });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    toast(ok ? okMsg : 'No se pudo copiar. Selecciona el texto y cópialo a mano.', ok ? 'ok' : 'error');
  }

  async function share(title, text) {
    if (navigator.share) {
      try { await navigator.share({ title, text }); return; } catch (e) { if (e?.name === 'AbortError') return; }
    }
    copyText(text, 'Copiado: pégalo en Teams, WhatsApp o el correo');
  }

  function actionButton(label, iconPath, onclick) {
    return h('button', {
      type: 'button', title: label, 'aria-label': label,
      class: 'inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-slate-500 ring-1 ring-inset ring-slate-300 hover:bg-slate-100 hover:text-slate-800 dark:ring-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-100',
      onclick: (e) => { e.preventDefault(); e.stopPropagation(); onclick(); },
    }, [icon(iconPath, 'h-3 w-3'), label]);
  }

  // ── Mi Stack ──────────────────────────────────────────────────────────────
  function loadStack() {
    const params = new URLSearchParams(location.search);
    const fromUrl = params.has(URL_SERVICES) || params.has(URL_TAGS);
    const split = (v) => (v || '').split(',').map((x) => x.trim()).filter(Boolean);
    if (fromUrl) {
      stack.services = new Set(split(params.get(URL_SERVICES)));
      stack.tags = new Set(split(params.get(URL_TAGS)));
      stack.enabled = true;
      saveStack();
      return true;
    }
    const saved = readLS(LS.stack, null);
    if (saved) {
      stack.services = new Set(saved.services || []);
      stack.tags = new Set(saved.tags || []);
      stack.enabled = !!saved.enabled;
    }
    return false;
  }
  function saveStack() {
    writeLS(LS.stack, { enabled: stack.enabled, services: [...stack.services], tags: [...stack.tags] });
    syncUrl();
  }
  function stackUrl(services, tags) {
    const u = new URL(location.href);
    u.hash = '';
    u.search = '';
    if (services.size) u.searchParams.set(URL_SERVICES, [...services].join(','));
    if (tags.size) u.searchParams.set(URL_TAGS, [...tags].join(','));
    return u.toString().replace(/%2C/g, ',');
  }
  /** La URL refleja el stack activo: copiar la barra de direcciones comparte el stack. */
  function syncUrl() {
    const u = new URL(location.href);
    u.searchParams.delete(URL_SERVICES);
    u.searchParams.delete(URL_TAGS);
    if (stackActive()) {
      if (stack.services.size) u.searchParams.set(URL_SERVICES, [...stack.services].join(','));
      if (stack.tags.size) u.searchParams.set(URL_TAGS, [...stack.tags].join(','));
    }
    try { history.replaceState(null, '', u.toString().replace(/%2C/g, ',')); } catch { /* vista previa sin historial */ }
  }
  const stackActive = () => stack.enabled && (stack.services.size > 0 || stack.tags.size > 0);
  // Si el stack no tiene servicios (o fabricantes) elegidos, esa parte no se filtra.
  const inStackService = (id) => !stackActive() || !stack.services.size || stack.services.has(id);
  const inStackAlert = (a) => !stackActive() || !stack.tags.size || a.tags.some((t) => stack.tags.has(t));

  const visibleCloud = () => data.cloud.filter((c) => inStackService(c.id));
  const visibleChecks = () => data.checks.filter((c) => inStackService(c.id));
  const stackAlerts = () => data.alerts.filter(inStackAlert);
  const allServices = () => [...data.cloud.map((c) => ({ ...c, kind: 'cloud' })), ...data.checks.map((c) => ({ ...c, kind: 'check' }))];
  const visibleServices = () => allServices().filter((s) => inStackService(s.id));

  function toggleStack(force) {
    if (!stack.services.size && !stack.tags.size) { openStackDialog(); return; }
    stack.enabled = force ?? !stack.enabled;
    saveStack();
    showAllAlerts = false;
    render();
    toast(stack.enabled ? 'Mostrando Mi Stack' : 'Mostrando todos los servicios');
  }

  // ── Última comprobación real (ejecuciones del workflow en GitHub) ─────────
  // data.json solo cambia cuando cambia algo, así que su fecha no dice cuándo
  // se comprobó por última vez. La API pública de GitHub sí (60 consultas/h por IP,
  // de sobra con una cada 5 min). El repositorio lo inyecta build_site.py.
  const REPO = document.querySelector('meta[name="pulso:repo"]')?.content || '';
  const CHECK_STALE_HOURS = 1.5;
  let lastRun = null;
  async function loadLastRun() {
    if (!REPO) return;
    try {
      const res = await fetch(`https://api.github.com/repos/${REPO}/actions/workflows/update.yml/runs?per_page=5`, { cache: 'no-store' });
      if (!res.ok) return;
      const runs = (await res.json()).workflow_runs || [];
      const done = runs.find((r) => r.status === 'completed');
      if (done) lastRun = { time: done.updated_at, ok: done.conclusion === 'success', url: done.html_url };
    } catch { /* sin red o API no disponible: se usa la fecha de los datos */ }
  }

  // ── Carga de datos ────────────────────────────────────────────────────────
  /** Próxima comprobación programada (hora local; los minutos coinciden en cualquier zona con desfase de horas enteras). */
  function nextCheck(from = new Date()) {
    const d = new Date(from);
    d.setSeconds(0, 0);
    for (let i = 0; i < 120; i++) {
      d.setMinutes(d.getMinutes() + 1);
      if (CHECK_MINUTES.includes(d.getMinutes())) return d;
    }
    return d;
  }

  let reloadTimer;
  function scheduleReload() {
    clearTimeout(reloadTimer);
    const at = +nextCheck() + CHECK_DELAY_MIN * 60_000;
    reloadTimer = setTimeout(() => { if (!document.hidden || notifyCfg.enabled) load(); scheduleReload(); }, at - Date.now());
  }

  async function load() {
    try {
      const [res] = await Promise.all([fetch(`${DATA_URL}?t=${Date.now()}`, { cache: 'no-store' }), loadLastRun()]);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      data = await res.json();
      data.history = data.history || [];
      render();
      checkNotifications();
    } catch (err) {
      renderBanners(err);
    }
  }

  // ── Render ────────────────────────────────────────────────────────────────
  function render() {
    renderHeader();
    renderBanners();
    renderKpis();
    renderCloud();
    renderChecks();
    renderSourceSelect();
    renderSevFilter();
    renderAlerts();
    renderHistory();
    renderSources();
  }

  function renderHeader() {
    const services = visibleServices();
    const st = services.length ? worst(services.map((s) => s.status).filter((s) => s !== 'unknown')) : 'unknown';
    const s = STATUS[st];
    const pill = $('overall');
    pill.className = `inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-semibold ring-1 ring-inset ${s.pill}`;
    pill.replaceChildren(
      h('span', { class: `h-2 w-2 rounded-full ${s.dot} ${st !== 'operational' ? 'pulse-dot' : ''}` }),
      h('span', {}, (stackActive() ? 'Mi Stack: ' : '') + OVERALL_LABEL[st]),
    );
    const up = $('updated');
    const next = fmtTime.format(nextCheck());
    if (lastRun) {
      up.textContent = `Comprobado: ${rel(lastRun.time)} · próxima ${next}`;
      up.title = `Última comprobación: ${abs(lastRun.time)} (${lastRun.ok ? 'correcta' : 'con errores'}). `
        + `Último cambio en los datos: ${abs(data.generated_at)}. Se comprueba a los :07 y :37 de cada hora y la página se actualiza sola. Hora peninsular.`;
    } else {
      up.textContent = `Datos: ${rel(data.generated_at)}`;
      up.title = `Último cambio en los datos: ${abs(data.generated_at)} (hora peninsular). Solo se reescriben cuando cambia algo.`;
    }

    const btn = $('btn-stack');
    const on = stackActive();
    btn.setAttribute('aria-pressed', String(on));
    btn.className = `inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium ${on
      ? 'bg-sky-600 text-white hover:bg-sky-500'
      : 'hover:bg-slate-100 dark:hover:bg-slate-800'}`;
    const n = stack.services.size + stack.tags.size;
    $('btn-stack-label').textContent = n ? `Mi Stack · ${n}` : 'Mi Stack';
    $('notify-dot').classList.toggle('hidden', !(notifyCfg.enabled && notifPermission() === 'granted'));

    const down = services.filter((x) => DOWN.has(x.status)).length;
    const crit = stackAlerts().filter((a) => a.severity === 'critical' && isFresh(a)).length;
    // El contador de incidencias va delante del título solo para personas: los
    // buscadores ejecutan el JS y no deben indexar "(3) Pulso IT".
    document.title = (down + crit && !IS_BOT ? `(${down + crit}) ` : '') + BASE_TITLE;
    const svg = `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7' fill='${s.fav}'/></svg>`;
    $('favicon').href = 'data:image/svg+xml,' + encodeURIComponent(svg);
  }

  function banner(kind, title, body, actions = []) {
    const cls = {
      warn: 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200',
      error: 'border-red-500/40 bg-red-500/10 text-red-800 dark:text-red-200',
      info: 'border-sky-500/40 bg-sky-500/10 text-sky-800 dark:text-sky-200',
    }[kind];
    return h('div', { class: `flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border px-4 py-2.5 text-sm ${cls}`, role: kind === 'error' ? 'alert' : 'status' }, [
      h('span', { class: 'min-w-0 flex-1' }, [h('strong', { class: 'font-semibold' }, title + ' '), body]),
      ...actions.map(([label, fn]) => h('button', { type: 'button', class: 'rounded px-2 py-0.5 text-xs font-medium underline-offset-2 hover:underline', onclick: fn }, label)),
    ]);
  }

  function renderBanners(loadError) {
    const out = [];
    if (loadError) {
      out.push(banner('error', 'No se pudo cargar data.json.', `${loadError.message}. Se mostrarán los últimos datos disponibles si los hay.`));
    }
    if (data && stackActive()) {
      const parts = [
        stack.services.size ? `${stack.services.size} servicio(s)` : 'todos los servicios',
        stack.tags.size ? `${stack.tags.size} fabricante(s) para CVE` : 'todos los CVE',
      ];
      out.push(banner('info', 'Viendo Mi Stack:', parts.join(' · ') + '.', [
        ['Ver todo', () => toggleStack(false)], ['Editar', openStackDialog], ['Copiar enlace', () => copyText(stackUrl(stack.services, stack.tags), 'Enlace de tu stack copiado')],
      ]));
    }
    if (data?.is_sample) {
      out.push(banner('info', 'Datos de ejemplo.', 'Este contenido es ficticio y sirve para ver el diseño. Se sustituirá por datos reales en la primera ejecución del workflow de GitHub Actions.'));
    }
    if (data && !data.is_sample && lastRun) {
      if (!lastRun.ok) {
        out.push(banner('warn', 'La última comprobación ha fallado.',
          `Fue ${rel(lastRun.time)}. Se muestran los últimos datos correctos (${rel(data.generated_at)}).`));
      } else if (ageHours(lastRun.time) > CHECK_STALE_HOURS) {
        out.push(banner('warn', 'Comprobaciones con retraso.',
          `La última comprobación fue ${rel(lastRun.time)}, y se esperaba una cada 30 minutos. Los estados pueden no estar al día.`));
      }
    } else if (data && !data.is_sample) {
      const limit = (data.heartbeat_hours || 6) + 1;
      if (ageHours(data.generated_at) > limit) {
        out.push(banner('warn', 'Datos posiblemente obsoletos.',
          `La última actualización es de ${rel(data.generated_at)}. Revisa la pestaña Actions del repositorio: el workflow puede estar fallando o desactivado.`));
      }
    }
    $('banners').replaceChildren(...out);
  }

  function kpi(label, value, sub, tone) {
    const tones = {
      red: 'text-red-600 dark:text-red-400', amber: 'text-amber-600 dark:text-amber-400',
      green: 'text-emerald-600 dark:text-emerald-400', slate: 'text-slate-700 dark:text-slate-200',
    };
    return h('div', { class: 'rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/60' }, [
      h('div', { class: 'text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400' }, label),
      h('div', { class: `mt-1 font-mono text-3xl font-semibold ${tones[tone]}` }, String(value)),
      h('div', { class: 'mt-0.5 text-xs text-slate-500' }, sub),
    ]);
  }

  function renderKpis() {
    const alerts = stackAlerts();
    const services = visibleServices();
    const crit24 = alerts.filter((a) => a.severity === 'critical' && isFresh(a)).length;
    const crit7 = alerts.filter((a) => a.severity === 'critical' && ageHours(a.published) < 24 * 7).length;
    const kev7 = alerts.filter((a) => a.kev && ageHours(a.published) < 24 * 7).length;
    const down = services.filter((s) => DOWN.has(s.status)).length;
    const degraded = services.filter((s) => ['degraded', 'maintenance'].includes(s.status)).length;
    const s = data.summary;
    const scope = stackActive() ? ' (Mi Stack)' : '';
    $('kpis').replaceChildren(
      kpi('Críticas 24 h' + scope, crit24, `${crit7} en 7 días`, crit24 ? 'red' : 'green'),
      kpi('Explotadas (KEV) 7 d' + scope, kev7, 'Catálogo CISA KEV', kev7 ? 'amber' : 'green'),
      kpi('Servicios con caída' + scope, down, `${degraded} degradados · ${services.length} vigilados`, down ? 'red' : degraded ? 'amber' : 'green'),
      kpi('Fuentes con error', s.sources_failed, `de ${s.sources_total} consultadas`, s.sources_failed ? 'amber' : 'green'),
    );
  }

  function statusBadge(status) {
    const s = STATUS[status] || STATUS.unknown;
    return h('span', { class: `inline-flex shrink-0 items-center gap-1.5 text-xs font-medium ${s.text}` }, [
      h('span', { class: `h-2 w-2 rounded-full ${s.dot} ${DOWN.has(status) ? 'pulse-dot' : ''}` }),
      s.label,
    ]);
  }

  /** Inicio de la incidencia en curso según el historial (precisión del cron). */
  const openEvent = (id) => data.history.find((e) => e.svc === id && !e.end);

  // ── Mensajes para el equipo ───────────────────────────────────────────────
  function serviceMessage(svc) {
    const s = STATUS[svc.status] || STATUS.unknown;
    const ev = openEvent(svc.id);
    const comps = (svc.components || []).filter((c) => !['operational', 'unknown'].includes(c.status)).map((c) => c.name);
    const lines = [`[INCIDENCIA] ${svc.name}: ${s.label.toLowerCase()}`];
    if (ev) lines.push(`Desde: ${abs(ev.start)} (hora peninsular, aprox.)`);
    if (comps.length) lines.push(`Afectado: ${comps.join(', ')}`);
    const incidents = (svc.incidents || []).map((i) => `- ${i.title}${i.status ? ` (${i.status})` : ''}`);
    if (incidents.length) lines.push('Detalle:', ...incidents);
    else if (svc.detail) lines.push(`Detalle: ${svc.detail}`);
    else if (svc.description) lines.push(`Detalle: ${svc.description}`);
    if (svc.url) lines.push(`${svc.kind === 'check' ? 'Servicio' : 'Estado oficial'}: ${svc.url}`);
    lines.push('', 'Estamos siguiendo la incidencia. Os avisaremos cuando se resuelva.');
    return lines.join('\n');
  }

  const alertLink = (a) => {
    const u = new URL(location.href);
    u.search = '';
    u.hash = `alerta=${encodeURIComponent(a.id)}`;
    return u.toString();
  };

  function alertMessage(a) {
    const sev = (SEV[a.severity] || SEV.info).label.toUpperCase();
    const lines = [`[SEGURIDAD · ${sev}] ${a.title}`, `Fuente: ${a.source} (${abs(a.published)})`];
    if (a.cves.length) lines.push(`CVE: ${a.cves.join(', ')}`);
    const products = a.tags.filter((t) => !['Explotada', 'Ransomware'].includes(t));
    if (products.length) lines.push(`Productos: ${products.join(', ')}`);
    if (a.kev || a.ransomware) {
      lines.push(`ATENCIÓN: ${[a.kev ? 'explotada activamente (CISA KEV)' : null, a.ransomware ? 'usada en campañas de ransomware' : null].filter(Boolean).join(' y ')}.`);
    }
    if (a.summary) lines.push('', a.summary);
    lines.push('');
    if (a.url) lines.push(`Más información: ${a.url}`);
    lines.push(`En el panel: ${alertLink(a)}`);
    lines.push('', products.length
      ? `Revisad si usamos ${products.join(', ')} y aplicad la actualización o la mitigación del fabricante.`
      : 'Revisad si nos afecta y aplicad la actualización o la mitigación del fabricante.');
    return lines.join('\n');
  }

  function eventMessage(e) {
    const s = STATUS[e.status] || STATUS.unknown;
    const end = e.end ? abs(e.end) : 'sigue en curso';
    const lines = [
      `[HISTORIAL] ${e.name}: ${s.label.toLowerCase()}`,
      `Desde ${abs(e.start)} hasta ${end} (hora peninsular)${e.end ? `, ${fmtDuration(new Date(e.end) - new Date(e.start))}` : ''}.`,
    ];
    if (e.components?.length) lines.push(`Afectado: ${e.components.join(', ')}`);
    if (e.detail) lines.push(`Detalle: ${e.detail}`);
    lines.push('Registro de Pulso IT (comprobación cada 30 min, las horas son aproximadas).');
    return lines.join('\n');
  }

  // ── Proveedores ───────────────────────────────────────────────────────────
  function chip(c) {
    const s = STATUS[c.status] || STATUS.unknown;
    const bad = c.status !== 'operational';
    return h('span', {
      class: `inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] ${bad
        ? 'bg-slate-100 font-medium ' + s.text + ' dark:bg-slate-800'
        : 'text-slate-500 dark:text-slate-400'}`,
      title: `${c.name}: ${s.label}${c.detail ? ' · ' + c.detail : ''}`,
    }, [h('span', { class: `h-1.5 w-1.5 shrink-0 rounded-full ${s.dot}` }), c.name]);
  }

  function cloudCard(c) {
    const bad = c.status !== 'operational';
    const comps = c.components || [];
    const ev = bad ? openEvent(c.id) : null;
    const body = [];
    if (comps.length) body.push(h('div', { class: 'flex flex-wrap gap-x-1 gap-y-0.5' }, comps.map(chip)));
    if (bad && c.description && !comps.length) body.push(h('div', { class: 'text-xs text-slate-500' }, c.description));
    if (c.note) body.push(h('div', { class: 'text-xs text-slate-500' }, c.note));
    for (const i of c.incidents || []) {
      body.push(h('div', { class: 'flex items-start gap-2 text-xs' }, [
        h('span', { class: `mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${(STATUS[i.impact] || STATUS.unknown).dot}` }),
        extLink(i.url, 'min-w-0 hover:underline', [i.title, i.status ? h('span', { class: 'text-slate-500' }, ` · ${i.status}`) : null]),
      ]));
    }
    if (bad && c.status !== 'unknown') {
      body.push(h('div', { class: 'flex flex-wrap items-center gap-1.5 pt-0.5' }, [
        ev ? h('span', { class: 'mr-auto text-[11px] text-slate-500', title: `Detectado el ${abs(ev.start)}` }, `Desde ${fmtTime.format(new Date(ev.start))} · ${dur(ev.start)}`) : h('span', { class: 'mr-auto' }),
        actionButton('Copiar aviso', ICON_COPY, () => copyText(serviceMessage({ ...c, kind: 'cloud' }), 'Aviso copiado: pégalo en el canal de tu equipo')),
      ]));
    }
    return h('div', {
      id: `svc-${c.id}`,
      class: `min-w-0 rounded-lg border px-3 py-2 ${bad
        ? 'border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-800/60'
        : 'border-slate-200 dark:border-slate-800'}`,
      title: c.description || '',
    }, [
      h('div', { class: 'flex items-center justify-between gap-2' }, [
        extLink(c.url, 'min-w-0 truncate text-sm font-medium hover:underline', c.name),
        statusBadge(c.status),
      ]),
      body.length ? h('div', { class: 'mt-1.5 space-y-1' }, body) : null,
    ]);
  }

  function renderCloud() {
    const cloud = visibleCloud();
    const ok = cloud.filter((c) => c.status === 'operational').length;
    $('cloud-count').textContent = `${ok}/${cloud.length} OK`;
    $('f-cloud-bad').checked = filters.cloudBad;
    const groups = new Map((data.cloud_groups || []).map((g) => [g, []]));
    for (const c of cloud) {
      if (filters.cloudBad && c.status === 'operational') continue;
      const g = c.group || 'Otros';
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(c);
    }
    const sections = [...groups].filter(([, items]) => items.length).map(([name, items]) => {
      const issues = items.filter((c) => !['operational', 'maintenance', 'unknown'].includes(c.status)).length;
      const maint = items.filter((c) => c.status === 'maintenance').length;
      return h('div', {}, [
        h('div', { class: 'mb-2 flex items-baseline gap-2' }, [
          h('h3', { class: 'text-xs font-semibold text-slate-600 dark:text-slate-300' }, name),
          h('span', { class: `font-mono text-[11px] ${issues ? 'text-amber-600 dark:text-amber-400' : maint ? 'text-sky-600 dark:text-sky-400' : 'text-slate-500'}` },
            [issues ? `${issues} con incidencias` : null, maint ? `${maint} en mantenimiento` : null].filter(Boolean).join(' · ') || 'todo operativo'),
        ]),
        h('div', { class: 'grid items-start gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4' }, items.map(cloudCard)),
      ]);
    });
    const empty = !cloud.length
      ? 'No hay proveedores en tu stack. Añádelos desde Mi Stack.'
      : 'Ningún proveedor con incidencias.';
    $('cloud').replaceChildren(...(sections.length ? sections : [h('p', { class: 'py-4 text-center text-sm text-slate-500' }, empty)]));
  }

  // ── Comprobaciones HTTP ───────────────────────────────────────────────────
  function renderChecks() {
    const checks = visibleChecks();
    const groups = new Map();
    for (const c of checks) {
      if (!groups.has(c.group)) groups.set(c.group, []);
      groups.get(c.group).push(c);
    }
    if (!checks.length) {
      $('checks').replaceChildren(h('p', { class: 'py-4 text-center text-sm text-slate-500' }, 'No hay comprobaciones HTTP en tu stack.'));
      return;
    }
    $('checks').replaceChildren(...[...groups].map(([name, items]) => h('div', {}, [
      h('div', { class: 'mb-1 text-xs font-semibold text-slate-500 dark:text-slate-400' }, name),
      h('div', { class: 'divide-y divide-slate-100 dark:divide-slate-800' }, items.map((c) => {
        const s = STATUS[c.status] || STATUS.unknown;
        const bad = c.status !== 'operational';
        const meta = [
          c.http_code ? `HTTP ${c.http_code}` : 'sin respuesta',
          c.latency_ms != null ? `${c.latency_ms} ms` : null,
        ].filter(Boolean).join(' · ');
        return h('div', { id: `svc-${c.id}`, class: 'flex items-center gap-2 py-1.5 text-sm', title: c.detail || s.label }, [
          h('span', { class: `h-2 w-2 shrink-0 rounded-full ${s.dot} ${c.status === 'major_outage' ? 'pulse-dot' : ''}` }),
          extLink(c.url, 'min-w-0 flex-1 truncate hover:underline', c.name),
          h('span', { class: 'hidden font-mono text-xs text-slate-500 sm:inline' }, meta),
          bad ? h('button', {
            type: 'button', title: 'Copiar aviso para el equipo', 'aria-label': `Copiar aviso de ${c.name}`,
            class: 'rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:hover:bg-slate-800 dark:hover:text-slate-100',
            onclick: () => copyText(serviceMessage({ ...c, kind: 'check' }), 'Aviso copiado: pégalo en el canal de tu equipo'),
          }, icon(ICON_COPY)) : null,
          h('span', { class: `shrink-0 whitespace-nowrap text-right text-xs ${s.text}`, title: `Estado desde ${abs(c.since)}` },
            bad ? `${s.label} · ${dur(c.since)}` : s.label),
        ]);
      })),
    ])));
  }

  // ── Alertas ───────────────────────────────────────────────────────────────
  function renderSourceSelect() {
    const sel = $('src');
    const names = new Map(data.alerts.map((a) => [a.source_id, a.source]));
    sel.replaceChildren(h('option', { value: '' }, 'Todas las fuentes'),
      ...[...names].map(([id, name]) => h('option', { value: id }, name)));
    sel.value = names.has(filters.src) ? filters.src : '';
  }

  function renderSevFilter() {
    const base = stackAlerts();
    const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, 0]));
    base.forEach((a) => { if (a.severity in counts) counts[a.severity]++; });
    const chipBtn = (value, label, n) => {
      const active = filters.sev === value;
      return h('button', {
        type: 'button', 'aria-pressed': String(active),
        class: `rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset transition ${active
          ? 'bg-sky-500 text-white ring-sky-500'
          : 'ring-slate-300 hover:bg-slate-100 dark:ring-slate-700 dark:hover:bg-slate-800'}`,
        onclick: () => { filters.sev = value; saveFilters(); renderSevFilter(); renderAlerts(); },
      }, [label, n !== undefined ? h('span', { class: 'ml-1 font-mono opacity-70' }, String(n)) : null]);
    };
    $('sev-filter').replaceChildren(
      chipBtn('', 'Todas', base.length),
      ...SEV_ORDER.filter((s) => counts[s]).map((s) => chipBtn(s, SEV[s].label, counts[s])),
    );
  }

  function matches(a) {
    if (!inStackAlert(a)) return false;
    if (filters.sev && a.severity !== filters.sev) return false;
    if (filters.src && a.source_id !== filters.src) return false;
    if (filters.pyme && !a.pyme) return false;
    if (filters.kev && !a.kev) return false;
    if (filters.fresh && !isFresh(a)) return false;
    if (filters.q) {
      const hay = `${a.title} ${a.summary} ${a.source} ${a.cves.join(' ')} ${a.tags.join(' ')}`.toLowerCase();
      return filters.q.toLowerCase().split(/\s+/).filter(Boolean).every((t) => hay.includes(t));
    }
    return true;
  }

  function tag(text, cls) {
    return h('span', { class: `rounded px-1.5 py-0.5 text-[11px] font-medium ${cls}` }, text);
  }

  function alertItem(a, focused) {
    const sev = SEV[a.severity] || SEV.info;
    const fresh = isFresh(a);
    const tags = [
      a.ransomware ? tag('Ransomware', 'bg-red-500/15 text-red-700 dark:text-red-300') : null,
      ...a.tags.filter((t) => t !== 'Ransomware').map((t) => tag(t,
        t === 'Explotada' ? 'bg-orange-500/15 text-orange-700 dark:text-orange-300'
          : stackActive() && stack.tags.has(t) ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300'
            : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300')),
      ...a.cves.slice(0, 4).map((c) => extLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}`,
        'rounded bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] text-sky-700 hover:underline dark:text-sky-300', c)),
      a.cves.length > 4 ? tag(`+${a.cves.length - 4} CVE`, 'text-slate-500') : null,
    ].filter(Boolean);

    return h('li', {
      id: `alert-${a.id}`,
      class: `rounded-lg border border-l-4 border-slate-200 ${sev.border} px-3 py-2.5 dark:border-slate-800 ${fresh
        ? 'bg-sky-50 dark:bg-sky-950/40' : 'bg-slate-50 dark:bg-slate-900'} ${focused ? 'flash' : ''}`,
    }, [
      h('div', { class: 'flex flex-wrap items-center gap-x-2 gap-y-1 text-xs' }, [
        h('span', { class: `rounded px-1.5 py-0.5 text-[11px] font-bold uppercase ${sev.badge}` }, sev.label),
        fresh ? h('span', { class: 'rounded bg-sky-500 px-1.5 py-0.5 text-[11px] font-bold uppercase text-white', title: 'Publicada en las últimas 24 horas' }, 'Nuevo · 24 h') : null,
        h('span', { class: 'font-medium text-slate-600 dark:text-slate-300' }, a.source),
        h('span', { class: 'text-slate-500', title: abs(a.published) }, `· ${rel(a.published)}`),
        h('span', { class: 'ml-auto flex gap-1' }, [
          actionButton('Copiar', ICON_COPY, () => copyText(alertMessage(a), 'Aviso de seguridad copiado')),
          actionButton('Compartir', ICON_SHARE, () => share(a.title, alertMessage(a))),
        ]),
      ]),
      h('h3', { class: 'mt-1 text-sm font-semibold leading-snug' }, extLink(a.url, 'hover:underline', a.title)),
      a.summary ? h('p', { class: 'mt-1 line-clamp-2 text-xs text-slate-600 dark:text-slate-400', title: a.summary }, a.summary) : null,
      tags.length ? h('div', { class: 'mt-1.5 flex flex-wrap gap-1' }, tags) : null,
    ]);
  }

  function renderAlerts() {
    const base = stackAlerts();
    let all = data.alerts.filter(matches);
    // Una alerta abierta desde un enlace compartido se muestra aunque los filtros la oculten.
    const focused = focusAlertId ? data.alerts.find((a) => a.id === focusAlertId) : null;
    if (focused && !all.includes(focused)) all = [focused, ...all];
    let list = showAllAlerts ? all : all.slice(0, ALERTS_PAGE);
    if (focused && !list.includes(focused)) list = [focused, ...list];
    $('alert-count').textContent = `${all.length}/${base.length}${stackActive() && stack.tags.size ? ' en Mi Stack' : ''}`;
    if (!all.length) {
      $('alerts').replaceChildren(h('li', { class: 'py-8 text-center text-sm text-slate-500' },
        base.length ? 'Ninguna alerta coincide con los filtros.'
          : stackActive() ? 'Ninguna alerta de los fabricantes de tu stack en los últimos 30 días.' : 'Sin alertas en los últimos 30 días.'));
      return;
    }
    $('alerts').replaceChildren(...list.map((a) => alertItem(a, a === focused)));
    if (all.length > ALERTS_PAGE) {
      $('alerts').append(h('li', { class: 'pt-1 text-center' }, h('button', {
        type: 'button',
        class: 'rounded-md px-3 py-1.5 text-sm font-medium text-sky-600 ring-1 ring-inset ring-slate-300 hover:bg-slate-100 dark:text-sky-400 dark:ring-slate-700 dark:hover:bg-slate-800',
        onclick: () => { showAllAlerts = !showAllAlerts; renderAlerts(); },
      }, showAllAlerts ? `Mostrar solo las ${ALERTS_PAGE} más recientes` : `Ver todas (${all.length})`)));
    }
  }

  function focusAlertFromHash() {
    const m = location.hash.match(/^#alerta=(.+)$/);
    if (!m || !data) return;
    focusAlertId = decodeURIComponent(m[1]);
    if (!data.alerts.some((a) => a.id === focusAlertId)) {
      toast('Esa alerta ya no está en el panel (tiene más de 30 días).', 'error');
      focusAlertId = null;
      return;
    }
    renderAlerts();
    requestAnimationFrame(() => document.getElementById(`alert-${focusAlertId}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }));
  }

  // ── Historial de caídas ───────────────────────────────────────────────────
  function historyEvents() {
    const q = $('history-q').value.trim().toLowerCase();
    return data.history.filter((e) => inStackService(e.svc) && (!q || `${e.name} ${e.group}`.toLowerCase().includes(q)));
  }

  function madridMidnight(d) {
    // Medianoche peninsular del día de "d" (aproximada vía desfase del navegador; vale para la tira).
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hour12: false })
      .formatToParts(d).map((p) => [p.type, p.value]));
    const hoursIntoDay = Number(parts.hour) % 24;
    const t = new Date(d);
    t.setMinutes(0, 0, 0);
    return new Date(t - hoursIntoDay * 3_600_000);
  }

  function renderHistory() {
    const days = data.history_days || 7;
    const events = historyEvents();
    $('history-count').textContent = `${events.length} evento(s)`;

    // Respuesta a "¿qué estaba caído el…?"
    const atVal = $('history-at').value;
    const answer = [];
    if (atVal) {
      const t = new Date(atVal);
      const hits = events.filter((e) => new Date(e.start) <= t && t < (e.end ? new Date(e.end) : new Date()));
      const since = toDate(data.history_since);
      const head = `El ${fmtAbs.format(t)}`;
      if (since && t < since) {
        answer.push(banner('warn', head + ':', `no hay registro. El historial empieza el ${abs(data.history_since)}.`));
      } else if (!hits.length) {
        answer.push(banner('info', head + ':', 'ningún servicio vigilado tenía incidencias según el panel. Si un usuario no pudo acceder, el problema probablemente estaba en su lado (red, equipo o credenciales).'));
      } else {
        answer.push(banner('warn', head + ':', `${hits.length} servicio(s) con incidencias: ${hits.map((e) => `${e.name} (${(STATUS[e.status] || STATUS.unknown).label.toLowerCase()})`).join(', ')}.`));
      }
    }
    $('history-answer').replaceChildren(...answer);

    // Tiras horarias por servicio (7 días, alineadas a medianoche peninsular).
    const start = madridMidnight(new Date(Date.now() - (days - 1) * 86_400_000));
    const hours = days * 24;
    const now = Date.now();
    const bySvc = new Map();
    for (const e of events) {
      if (!bySvc.has(e.svc)) bySvc.set(e.svc, []);
      bySvc.get(e.svc).push(e);
    }
    const strips = [];
    if (bySvc.size) {
      const dayLabels = Array.from({ length: days }, (_, i) => fmtDay.format(new Date(+start + i * 86_400_000 + 12 * 3_600_000)));
      strips.push(h('div', { class: 'flex min-w-[42rem] items-end gap-2' }, [
        h('div', { class: 'w-44 shrink-0' }),
        h('div', { class: 'grid flex-1 text-[10px] text-slate-500', style: `grid-template-columns: repeat(${days}, minmax(0, 1fr))` },
          dayLabels.map((d) => h('span', { class: 'border-l border-slate-200 pl-1 capitalize dark:border-slate-700' }, d))),
      ]));
      for (const [svcId, evs] of bySvc) {
        const cells = [];
        for (let i = 0; i < hours; i++) {
          const c0 = +start + i * 3_600_000;
          const c1 = c0 + 3_600_000;
          const hit = evs.filter((e) => new Date(e.start) < c1 && (e.end ? +new Date(e.end) : now) > c0).map((e) => e.status);
          const future = c0 > now;
          const st = hit.length ? worst(hit) : null;
          cells.push(h('span', {
            class: `h-4 ${st ? (STATUS[st] || STATUS.unknown).dot : future ? 'bg-transparent' : 'bg-slate-200 dark:bg-slate-800'} ${i % 24 === 0 ? 'ml-px' : ''}`,
            title: st ? `${fmtAbs.format(new Date(c0))}: ${(STATUS[st] || STATUS.unknown).label}` : null,
          }));
        }
        strips.push(h('div', { class: 'flex min-w-[42rem] items-center gap-2' }, [
          h('button', {
            type: 'button', class: 'w-44 shrink-0 truncate text-left text-xs hover:underline', title: 'Filtrar por este servicio',
            onclick: () => { $('history-q').value = evs[0].name; renderHistory(); },
          }, evs[0].name),
          h('div', { class: 'grid flex-1 gap-px', style: `grid-template-columns: repeat(${hours}, minmax(0, 1fr))` }, cells),
        ]));
      }
    }
    $('history-strips').replaceChildren(...strips);

    // Lista de eventos (más recientes primero).
    $('history-list').replaceChildren(...(events.length ? events.slice(0, 100).map((e) => {
      const s = STATUS[e.status] || STATUS.unknown;
      const end = e.end ? new Date(e.end) : null;
      return h('li', { class: 'flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md px-2 py-1.5 text-sm hover:bg-slate-50 dark:hover:bg-slate-800/50' }, [
        h('span', { class: `inline-flex w-28 shrink-0 items-center gap-1.5 text-xs font-medium ${s.text}` }, [h('span', { class: `h-2 w-2 rounded-full ${s.dot}` }), s.label]),
        h('span', { class: 'min-w-0 font-medium' }, e.name),
        h('span', { class: 'font-mono text-xs text-slate-500' },
          `${abs(e.start)} → ${end ? (end.toDateString() === new Date(e.start).toDateString() ? fmtTime.format(end) : abs(e.end)) : 'en curso'} · ${fmtDuration((end || new Date()) - new Date(e.start))}`),
        e.components?.length ? h('span', { class: 'text-xs text-slate-500' }, e.components.join(', ')) : null,
        e.detail ? h('span', { class: 'min-w-0 flex-1 truncate text-xs text-slate-500', title: e.detail }, e.detail) : h('span', { class: 'flex-1' }),
        actionButton('Copiar', ICON_COPY, () => copyText(eventMessage(e), 'Registro copiado')),
      ]);
    }) : [h('li', { class: 'py-4 text-center text-sm text-slate-500' },
      data.history.length ? 'Ningún evento coincide con el filtro.' : 'Sin caídas registradas en los últimos 7 días.')]));

    $('history-note').textContent = `Se comprueba cada 30 minutos: las horas de inicio y fin son aproximadas. Registro desde el ${abs(data.history_since)}.`;
  }

  function renderSources() {
    $('sources').replaceChildren(...data.sources.map((s) => {
      const state = s.ok ? 'ok' : s.transient ? 'transient' : 'error';
      const cls = {
        ok: 'text-slate-600 ring-slate-300 dark:text-slate-400 dark:ring-slate-700',
        transient: 'bg-amber-500/10 text-amber-700 ring-amber-500/40 dark:text-amber-300',
        error: 'bg-red-500/10 text-red-700 ring-red-500/40 dark:text-red-300',
      }[state];
      const dot = { ok: 'bg-emerald-500', transient: 'bg-amber-500', error: 'bg-red-500' }[state];
      const title = state === 'ok' ? 'Consultada correctamente'
        : `${state === 'transient' ? 'Fallo puntual' : 'Error'} desde ${abs(s.failing_since)}: ${s.error}`;
      return h('span', { class: `inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 ring-1 ring-inset ${cls}`, title },
        [h('span', { class: `h-1.5 w-1.5 rounded-full ${dot}` }), s.name.replace(/^Estado /, '')]);
    }));
  }

  // ── Editor de Mi Stack ────────────────────────────────────────────────────
  const draft = { services: new Set(), tags: new Set(), tab: 'cloud' };
  const TABS = [['cloud', 'Proveedores'], ['checks', 'Comprobaciones HTTP'], ['tags', 'Fabricantes (CVE)']];

  function openStackDialog() {
    if (!data) return;
    draft.services = new Set(stack.services);
    draft.tags = new Set(stack.tags);
    $('stack-q').value = '';
    renderStackDialog();
    $('stack-dialog').showModal();
  }

  function knownTags() {
    const counts = new Map();
    for (const a of data.alerts) for (const t of a.tags) counts.set(t, (counts.get(t) || 0) + 1);
    const tags = data.known_tags?.length ? data.known_tags : [...counts.keys()].sort((x, y) => x.localeCompare(y, 'es'));
    return tags.map((t) => ({ id: t, name: t, count: counts.get(t) || 0 }));
  }

  function stackGroups() {
    if (draft.tab === 'cloud') {
      const groups = new Map((data.cloud_groups || []).map((g) => [g, []]));
      for (const c of data.cloud) { if (!groups.has(c.group)) groups.set(c.group, []); groups.get(c.group).push({ id: c.id, name: c.name }); }
      return { set: draft.services, groups };
    }
    if (draft.tab === 'checks') {
      const groups = new Map();
      for (const c of data.checks) { if (!groups.has(c.group)) groups.set(c.group, []); groups.get(c.group).push({ id: c.id, name: c.name }); }
      return { set: draft.services, groups };
    }
    return { set: draft.tags, groups: new Map([['Fabricantes y temas (número de alertas actuales)', knownTags()]]) };
  }

  function renderStackDialog() {
    $('stack-tabs').replaceChildren(...TABS.map(([id, label]) => h('button', {
      type: 'button', role: 'tab', 'aria-selected': String(draft.tab === id),
      class: `rounded px-2.5 py-1 font-medium ${draft.tab === id ? 'bg-white shadow-sm dark:bg-slate-950' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`,
      onclick: () => { draft.tab = id; renderStackDialog(); },
    }, label)));

    const q = $('stack-q').value.trim().toLowerCase();
    const { set, groups } = stackGroups();
    const body = [];
    for (const [name, items] of groups) {
      const shown = items.filter((i) => !q || i.name.toLowerCase().includes(q));
      if (!shown.length) continue;
      const allOn = shown.every((i) => set.has(i.id));
      body.push(h('fieldset', { class: 'mb-4' }, [
        h('div', { class: 'mb-1.5 flex items-center gap-2' }, [
          h('legend', { class: 'text-xs font-semibold text-slate-600 dark:text-slate-300' }, name),
          h('button', {
            type: 'button', class: 'text-[11px] text-sky-600 hover:underline dark:text-sky-400',
            onclick: () => { shown.forEach((i) => (allOn ? set.delete(i.id) : set.add(i.id))); renderStackDialog(); },
          }, allOn ? 'Quitar todos' : 'Marcar todos'),
        ]),
        h('div', { class: 'grid gap-x-4 gap-y-1 sm:grid-cols-2 lg:grid-cols-3' }, shown.map((i) => h('label', {
          class: 'flex min-w-0 cursor-pointer items-center gap-2 rounded px-1 py-0.5 text-sm hover:bg-slate-50 dark:hover:bg-slate-800/60',
        }, [
          h('input', {
            type: 'checkbox', class: 'accent-sky-500', checked: set.has(i.id),
            onchange: (e) => { e.target.checked ? set.add(i.id) : set.delete(i.id); updateStackSummary(); },
          }),
          h('span', { class: 'min-w-0 truncate' }, i.name),
          i.count !== undefined ? h('span', { class: 'ml-auto font-mono text-[11px] text-slate-500' }, String(i.count)) : null,
        ]))),
      ]));
    }
    $('stack-body').replaceChildren(...(body.length ? body : [h('p', { class: 'py-6 text-center text-sm text-slate-500' }, 'Nada coincide con el filtro.')]));
    updateStackSummary();
  }

  function updateStackSummary() {
    const ids = new Set(data.cloud.map((c) => c.id));
    const nCloud = [...draft.services].filter((x) => ids.has(x)).length;
    const nChecks = draft.services.size - nCloud;
    $('stack-summary').textContent = `${nCloud} proveedor(es) · ${nChecks} comprobación(es) · ${draft.tags.size} fabricante(s). `
      + 'Lo que dejes vacío no se filtra.';
  }

  // ── Avisos de escritorio ──────────────────────────────────────────────────
  const notifPermission = () => ('Notification' in window ? Notification.permission : 'unsupported');

  function renderNotifyDialog() {
    const perm = notifPermission();
    const box = $('notify-perm');
    const msg = {
      unsupported: ['Este navegador no admite avisos de escritorio.', 'bg-red-500/10 text-red-700 dark:text-red-300'],
      denied: ['Has bloqueado los avisos para esta web. Actívalos en la configuración del sitio del navegador (icono del candado).', 'bg-red-500/10 text-red-700 dark:text-red-300'],
      default: ['El navegador te pedirá permiso al activarlos.', 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'],
      granted: [notifyCfg.enabled ? 'Avisos activados en este navegador.' : 'Permiso concedido. Los avisos están desactivados.', notifyCfg.enabled
        ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300' : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'],
    }[perm];
    box.textContent = msg[0];
    box.className = `rounded-lg px-3 py-2 text-sm ${msg[1]}`;
    for (const k of ['down', 'degraded', 'recovered', 'cve']) $(`n-${k}`).checked = !!notifyCfg[k];
    const btn = $('notify-toggle');
    btn.textContent = notifyCfg.enabled && perm === 'granted' ? 'Desactivar avisos' : 'Activar avisos';
    btn.disabled = perm === 'unsupported' || perm === 'denied';
    btn.classList.toggle('opacity-50', btn.disabled);
    $('notify-test').disabled = perm !== 'granted';
    $('notify-test').classList.toggle('opacity-50', perm !== 'granted');
  }

  async function toggleNotifications() {
    if (notifyCfg.enabled && notifPermission() === 'granted') {
      notifyCfg.enabled = false;
    } else {
      const perm = notifPermission() === 'granted' ? 'granted' : await Notification.requestPermission();
      notifyCfg.enabled = perm === 'granted';
      if (notifyCfg.enabled) { writeLS(LS.lastStatus, null); checkNotifications(); }
    }
    writeLS(LS.notify, notifyCfg);
    renderNotifyDialog();
    if (data) renderHeader();
    toast(notifyCfg.enabled ? 'Avisos de escritorio activados' : 'Avisos de escritorio desactivados');
  }

  function notify(title, body, targetId, tagId) {
    try {
      const n = new Notification(title, { body, tag: tagId, icon: $('favicon').href });
      n.onclick = () => {
        window.focus();
        n.close();
        if (targetId?.startsWith('alert-')) { location.hash = `alerta=${encodeURIComponent(targetId.slice(6))}`; return; }
        const el = targetId && document.getElementById(targetId);
        if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.classList.add('flash'); setTimeout(() => el.classList.remove('flash'), 2500); }
      };
    } catch { /* algunos navegadores móviles solo admiten avisos desde un service worker */ }
  }

  /** Compara con el último estado visto en este navegador y avisa de los cambios. */
  function checkNotifications() {
    if (!data || !notifyCfg.enabled || notifPermission() !== 'granted') return;
    const services = visibleServices();
    const prev = readLS(LS.lastStatus, null);
    const next = Object.fromEntries(services.map((s) => [s.id, s.status]));
    if (prev) {
      for (const s of services) {
        const before = prev[s.id];
        if (!before || before === s.status || s.status === 'unknown') continue;
        const label = (STATUS[s.status] || STATUS.unknown).label;
        if (DOWN.has(s.status) && !DOWN.has(before) && notifyCfg.down) {
          notify(`${label}: ${s.name}`, (s.incidents?.[0]?.title || s.detail || s.description || 'Incidencia detectada en el panel'), `svc-${s.id}`, `svc-${s.id}`);
        } else if (s.status === 'degraded' && before === 'operational' && notifyCfg.degraded) {
          notify(`Degradado: ${s.name}`, s.incidents?.[0]?.title || s.detail || s.description || '', `svc-${s.id}`, `svc-${s.id}`);
        } else if (s.status === 'operational' && before !== 'operational' && before !== 'unknown' && notifyCfg.recovered) {
          notify(`Recuperado: ${s.name}`, 'El servicio vuelve a estar operativo.', `svc-${s.id}`, `svc-${s.id}`);
        }
      }
    }
    writeLS(LS.lastStatus, { ...(prev || {}), ...next });

    // CVE críticos nuevos de tu stack (la primera vez solo se memorizan, sin avisar).
    const seen = readLS(LS.notifiedCves, null);
    const fresh = stackAlerts().filter((a) => a.severity === 'critical' && isFresh(a));
    if (seen && notifyCfg.cve) {
      const pending = fresh.filter((a) => !seen.includes(a.id));
      pending.slice(0, 3).forEach((a) => notify(`CVE crítico: ${a.tags.filter((t) => t !== 'Explotada').join(', ') || a.source}`, a.title, `alert-${a.id}`, `alert-${a.id}`));
      if (pending.length > 3) notify(`${pending.length - 3} CVE críticos más`, 'Abre el panel para verlos.', null, 'cve-more');
    }
    writeLS(LS.notifiedCves, [...new Set([...(seen || []), ...fresh.map((a) => a.id)])].slice(-400));
  }

  // ── Avisos por correo ─────────────────────────────────────────────────────
  // El formulario solo existe si el despliegue tiene configurados el responsable del
  // tratamiento y el contacto (build_site.py añade <meta name="pulso:email" content="on">).
  const EMAIL_ON = document.querySelector('meta[name="pulso:email"]')?.content === 'on';
  // URL de la API (Worker). Por defecto workers.dev: funciona aunque el subdominio no pase por la zona.
  const API_BASE = (document.querySelector('meta[name="pulso:api"]')?.content || '').replace(/\/+$/, '');

  function renderEmailForm() {
    if (!EMAIL_ON) return;
    $('email-form').classList.remove('hidden');
    const nS = stack.services.size, nT = stack.tags.size;
    $('email-scope').textContent = nS || nT
      ? `Recibirás por correo los cambios de tu Mi Stack: ${nS ? `${nS} servicio(s)` : 'todos los servicios'} y ${nT ? `${nT} fabricante(s)` : 'todos los CVE críticos'}. Para cambiarlo, edita Mi Stack y vuelve a suscribirte.`
      : 'No tienes Mi Stack configurado: recibirás avisos de todos los servicios y de todos los CVE críticos. Puedes configurarlo antes con el botón Mi Stack.';
  }

  function emailMsg(text, kind) {
    const el = $('email-msg');
    el.textContent = text;
    el.className = `rounded-md px-3 py-2 text-sm ${kind === 'ok'
      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
      : 'bg-red-500/10 text-red-700 dark:text-red-300'}`;
  }

  async function submitEmail(e) {
    e.preventDefault();
    const email = $('email-address').value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) { emailMsg('Escribe un correo válido.', 'error'); return; }
    if (!$('email-consent').checked) { emailMsg('Tienes que aceptar la política de privacidad.', 'error'); return; }
    const prefs = { down: $('e-down').checked, recovered: $('e-recovered').checked, cve: $('e-cve').checked };
    if (!prefs.down && !prefs.cve) { emailMsg('Elige al menos caídas o CVE críticos.', 'error'); return; }
    const btn = $('email-submit');
    btn.disabled = true;
    try {
      const res = await fetch(API_BASE ? `${API_BASE}/api/subscribe` : 'api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email, consent: true, prefs, website: $('email-website').value,
          services: [...stack.services], tags: [...stack.tags],
        }),
      });
      const body = await res.json().catch(() => ({}));
      emailMsg(body.message || body.error || `Error ${res.status}`, res.ok && body.ok ? 'ok' : 'error');
      if (res.ok && body.ok) $('email-address').value = '';
    } catch {
      emailMsg('No se pudo conectar. Comprueba tu conexión e inténtalo de nuevo.', 'error');
    } finally {
      btn.disabled = false;
    }
  }

  // ── Filtros y eventos ─────────────────────────────────────────────────────
  function saveFilters() { writeLS(LS.filters, { ...filters, q: '' }); }

  function bind() {
    const q = $('q'), src = $('src');
    const boxes = { 'f-pyme': 'pyme', 'f-kev': 'kev', 'f-new': 'fresh' };
    for (const [id, key] of Object.entries(boxes)) {
      $(id).checked = !!filters[key];
      $(id).addEventListener('change', () => { filters[key] = $(id).checked; saveFilters(); showAllAlerts = false; data && renderAlerts(); });
    }
    $('f-cloud-bad').addEventListener('change', () => { filters.cloudBad = $('f-cloud-bad').checked; saveFilters(); data && renderCloud(); });
    let t;
    q.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { filters.q = q.value.trim(); data && renderAlerts(); }, 150); });
    src.addEventListener('change', () => { filters.src = src.value; saveFilters(); data && renderAlerts(); });

    $('btn-theme').addEventListener('click', toggleTheme);
    $('btn-stack').addEventListener('click', () => toggleStack());
    $('btn-stack-edit').addEventListener('click', openStackDialog);

    // Editor de Mi Stack
    $('stack-q').addEventListener('input', renderStackDialog);
    $('stack-save').addEventListener('click', () => {
      stack.services = new Set(draft.services);
      stack.tags = new Set(draft.tags);
      stack.enabled = stack.services.size + stack.tags.size > 0;
      saveStack();
      $('stack-dialog').close();
      writeLS(LS.lastStatus, null); // el conjunto vigilado ha cambiado: no avisar de lo que ya estaba
      render();
      toast(stack.enabled ? 'Mi Stack guardado y activado' : 'Mi Stack vacío: se muestra todo');
    });
    $('stack-copy').addEventListener('click', () => copyText(stackUrl(draft.services, draft.tags), 'Enlace copiado: quien lo abra verá este stack'));
    $('stack-clear').addEventListener('click', () => { draft.services.clear(); draft.tags.clear(); renderStackDialog(); });

    // Avisos de escritorio
    $('btn-notify').addEventListener('click', () => { renderNotifyDialog(); renderEmailForm(); $('notify-dialog').showModal(); });
    $('email-form').addEventListener('submit', submitEmail);
    $('notify-toggle').addEventListener('click', toggleNotifications);
    $('notify-test').addEventListener('click', () => notify('Prueba de Pulso IT', 'Así se verán los avisos de caídas y CVE críticos.', null, 'test'));
    for (const k of ['down', 'degraded', 'recovered', 'cve']) {
      $(`n-${k}`).addEventListener('change', () => { notifyCfg[k] = $(`n-${k}`).checked; writeLS(LS.notify, notifyCfg); });
    }

    // Historial
    $('history-form').addEventListener('submit', (e) => e.preventDefault());
    $('history-at').addEventListener('change', () => data && renderHistory());
    let th;
    $('history-q').addEventListener('input', () => { clearTimeout(th); th = setTimeout(() => data && renderHistory(), 150); });
    $('history-clear').addEventListener('click', () => { $('history-at').value = ''; $('history-q').value = ''; data && renderHistory(); });

    window.addEventListener('hashchange', focusAlertFromHash);

    document.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector('dialog[open]')) return;
      const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName);
      if (e.key === '/' && !typing) { e.preventDefault(); q.focus(); }
      else if (e.key === 'Escape' && document.activeElement === q) { q.value = ''; filters.q = ''; q.blur(); data && renderAlerts(); }
      else if (!typing && e.key.toLowerCase() === 't') toggleTheme();
      else if (!typing && e.key.toLowerCase() === 's') toggleStack();
    });

    // Recarga justo después de cada comprobación programada, más una de respaldo
    // por si el navegador congela los temporizadores (pestañas en segundo plano).
    scheduleReload();
    setInterval(() => { if (!document.hidden || notifyCfg.enabled) load(); }, FALLBACK_REFRESH_MS);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
    // Refresca los "hace X min" sin pedir datos.
    setInterval(() => { if (data && !document.hidden) { renderHeader(); renderBanners(); } }, 60_000);
  }

  function toggleTheme() {
    const dark = document.documentElement.classList.toggle('dark');
    try { localStorage.setItem(LS.theme, dark ? 'dark' : 'light'); } catch { /* sin almacenamiento */ }
  }

  const fromLink = loadStack();
  bind();
  load().then(() => {
    focusAlertFromHash();
    if (fromLink && data) toast('Stack cargado desde el enlace y guardado en este navegador');
  });
})();
