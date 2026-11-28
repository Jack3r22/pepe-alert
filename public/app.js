/* Panel SysAdmin — frontend sin dependencias.
 * Lee data.json (generado por scripts/update_data.py) y pinta el panel.
 * Todo el texto externo se inserta con textContent: nada de innerHTML con
 * datos de feeds (evita XSS si una fuente publicase HTML malicioso).
 */
(() => {
  'use strict';

  const DATA_URL = 'data.json';
  const REFRESH_MS = 5 * 60 * 1000;
  const TZ = 'Europe/Madrid';
  const LS = { filters: 'filters.v1', lastVisit: 'lastVisit.v1', theme: 'theme' };

  // ── Diccionarios de presentación ──────────────────────────────────────────
  const STATUS = {
    operational:    { label: 'Operativo',      dot: 'bg-emerald-500', text: 'text-emerald-600 dark:text-emerald-400', pill: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 ring-emerald-500/30', fav: '#10b981' },
    maintenance:    { label: 'Mantenimiento',  dot: 'bg-sky-500',     text: 'text-sky-600 dark:text-sky-400',         pill: 'bg-sky-500/10 text-sky-600 dark:text-sky-400 ring-sky-500/30',                 fav: '#0ea5e9' },
    degraded:       { label: 'Degradado',      dot: 'bg-amber-500',   text: 'text-amber-600 dark:text-amber-400',     pill: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 ring-amber-500/30',         fav: '#f59e0b' },
    partial_outage: { label: 'Caída parcial',  dot: 'bg-orange-500',  text: 'text-orange-600 dark:text-orange-400',   pill: 'bg-orange-500/10 text-orange-600 dark:text-orange-400 ring-orange-500/30',     fav: '#f97316' },
    major_outage:   { label: 'Caído',          dot: 'bg-red-500',     text: 'text-red-600 dark:text-red-400',         pill: 'bg-red-500/10 text-red-600 dark:text-red-400 ring-red-500/30',                 fav: '#ef4444' },
    unknown:        { label: 'Sin datos',      dot: 'bg-slate-400',   text: 'text-slate-500',                         pill: 'bg-slate-500/10 text-slate-500 ring-slate-500/30',                             fav: '#64748b' },
  };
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
  let lastVisit = 0;
  const filters = Object.assign(
    { sev: '', src: '', q: '', pyme: false, kev: false, cloudBad: false },
    readLS(LS.filters, {}),
  );

  // ── Utilidades ────────────────────────────────────────────────────────────
  function readLS(key, fallback) {
    try { const v = localStorage.getItem(key); return v === null ? fallback : JSON.parse(v); } catch { return fallback; }
  }
  function writeLS(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* modo privado, etc. */ }
  }
  const $ = (id) => document.getElementById(id);

  /** Crea un elemento de forma segura. children: string | Node | array. */
  function h(tag, attrs = {}, children = []) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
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

  const fmtAbs = new Intl.DateTimeFormat('es-ES', { timeZone: TZ, dateStyle: 'medium', timeStyle: 'short' });
  const fmtRel = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });
  function abs(iso) { const d = iso ? new Date(iso) : null; return d && !isNaN(d) ? fmtAbs.format(d) : '—'; }
  function rel(iso) {
    const d = iso ? new Date(iso) : null;
    if (!d || isNaN(d)) return '—';
    const s = Math.round((d - Date.now()) / 1000);
    const a = Math.abs(s);
    if (a < 60) return 'ahora mismo';
    if (a < 3600) return fmtRel.format(Math.round(s / 60), 'minute');
    if (a < 86400) return fmtRel.format(Math.round(s / 3600), 'hour');
    return fmtRel.format(Math.round(s / 86400), 'day');
  }
  /** Duración compacta desde una fecha: "5 min", "3 h", "2 d". */
  function dur(iso) {
    const m = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
    if (isNaN(m)) return '';
    return m < 60 ? `${m} min` : m < 1440 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} d`;
  }
  const ageHours = (iso) => (Date.now() - new Date(iso)) / 3_600_000;

  // ── Carga de datos ────────────────────────────────────────────────────────
  async function load() {
    const btn = $('btn-refresh');
    btn.classList.add('animate-spin');
    try {
      const res = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      data = await res.json();
      render();
    } catch (err) {
      renderBanners(err);
    } finally {
      setTimeout(() => btn.classList.remove('animate-spin'), 400);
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
    renderSources();
  }

  function renderHeader() {
    const st = STATUS[data.summary.overall] ? data.summary.overall : 'unknown';
    const s = STATUS[st];
    const pill = $('overall');
    pill.className = `inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-semibold ring-1 ring-inset ${s.pill}`;
    pill.replaceChildren(
      h('span', { class: `h-2 w-2 rounded-full ${s.dot} ${st !== 'operational' ? 'pulse-dot' : ''}` }),
      h('span', {}, OVERALL_LABEL[st]),
    );
    const up = $('updated');
    up.textContent = `Datos: ${rel(data.generated_at)}`;
    up.title = `Generado el ${abs(data.generated_at)} (hora peninsular)`;

    const problems = data.summary.services_down + data.summary.alerts_critical_24h;
    document.title = (problems ? `(${problems}) ` : '') + 'Panel SysAdmin';
    const svg = `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><circle cx='8' cy='8' r='7' fill='${s.fav}'/></svg>`;
    $('favicon').href = 'data:image/svg+xml,' + encodeURIComponent(svg);
  }

  function banner(kind, title, body) {
    const cls = {
      warn: 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200',
      error: 'border-red-500/40 bg-red-500/10 text-red-800 dark:text-red-200',
      info: 'border-sky-500/40 bg-sky-500/10 text-sky-800 dark:text-sky-200',
    }[kind];
    return h('div', { class: `rounded-lg border px-4 py-2.5 text-sm ${cls}`, role: kind === 'error' ? 'alert' : 'status' }, [
      h('strong', { class: 'font-semibold' }, title + ' '), body,
    ]);
  }

  function renderBanners(loadError) {
    const out = [];
    if (loadError) {
      out.push(banner('error', 'No se pudo cargar data.json.', `${loadError.message}. Se mostrarán los últimos datos disponibles si los hay.`));
    }
    if (data?.is_sample) {
      out.push(banner('info', 'Datos de ejemplo.', 'Este contenido es ficticio y sirve para ver el diseño. Se sustituirá por datos reales en la primera ejecución del workflow de GitHub Actions.'));
    }
    if (data && !data.is_sample) {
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
    const s = data.summary;
    $('kpis').replaceChildren(
      kpi('Críticas 24 h', s.alerts_critical_24h, `${s.alerts_critical_7d} en 7 días`, s.alerts_critical_24h ? 'red' : 'green'),
      kpi('Explotadas (KEV) 7 d', s.kev_7d, 'Catálogo CISA KEV', s.kev_7d ? 'amber' : 'green'),
      kpi('Servicios con caída', s.services_down, `${s.services_degraded} degradados · ${s.services_total} vigilados`, s.services_down ? 'red' : s.services_degraded ? 'amber' : 'green'),
      kpi('Fuentes con error', s.sources_failed, `de ${s.sources_total} consultadas`, s.sources_failed ? 'amber' : 'green'),
    );
  }

  function statusBadge(status) {
    const s = STATUS[status] || STATUS.unknown;
    return h('span', { class: `inline-flex shrink-0 items-center gap-1.5 text-xs font-medium ${s.text}` }, [
      h('span', { class: `h-2 w-2 rounded-full ${s.dot} ${['major_outage', 'partial_outage'].includes(status) ? 'pulse-dot' : ''}` }),
      s.label,
    ]);
  }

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
    return h('div', {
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
    const ok = data.cloud.filter((c) => c.status === 'operational').length;
    $('cloud-count').textContent = `${ok}/${data.cloud.length} OK`;
    const onlyBad = $('f-cloud-bad').checked;
    const order = data.cloud_groups || [];
    const groups = new Map(order.map((g) => [g, []]));
    for (const c of data.cloud) {
      if (onlyBad && c.status === 'operational') continue;
      const g = c.group || 'Otros';
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(c);
    }
    const sections = [...groups].filter(([, items]) => items.length).map(([name, items]) => {
      const issues = items.filter((c) => !['operational', 'maintenance'].includes(c.status)).length;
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
    $('cloud').replaceChildren(...(sections.length ? sections
      : [h('p', { class: 'py-4 text-center text-sm text-slate-500' }, 'Ningún proveedor con incidencias.')]));
  }

  function renderChecks() {
    const groups = new Map();
    for (const c of data.checks) {
      if (!groups.has(c.group)) groups.set(c.group, []);
      groups.get(c.group).push(c);
    }
    $('checks').replaceChildren(...[...groups].map(([name, items]) => h('div', {}, [
      h('div', { class: 'mb-1 text-xs font-semibold text-slate-500 dark:text-slate-400' }, name),
      h('div', { class: 'divide-y divide-slate-100 dark:divide-slate-800' }, items.map((c) => {
        const s = STATUS[c.status] || STATUS.unknown;
        const meta = [
          c.http_code ? `HTTP ${c.http_code}` : 'sin respuesta',
          c.latency_ms != null ? `${c.latency_ms} ms` : null,
        ].filter(Boolean).join(' · ');
        return h('div', { class: 'flex items-center gap-2 py-1.5 text-sm', title: c.detail || s.label }, [
          h('span', { class: `h-2 w-2 shrink-0 rounded-full ${s.dot} ${c.status === 'major_outage' ? 'pulse-dot' : ''}` }),
          extLink(c.url, 'min-w-0 flex-1 truncate hover:underline', c.name),
          h('span', { class: 'hidden font-mono text-xs text-slate-500 sm:inline' }, meta),
          h('span', { class: `shrink-0 whitespace-nowrap text-right text-xs ${s.text}`, title: `Estado desde ${abs(c.since)}` },
            c.status === 'operational' ? s.label : `${s.label} · ${dur(c.since)}`),
        ]);
      })),
    ])));
  }

  function renderSourceSelect() {
    const sel = $('src');
    const names = new Map(data.alerts.map((a) => [a.source_id, a.source]));
    sel.replaceChildren(h('option', { value: '' }, 'Todas las fuentes'),
      ...[...names].map(([id, name]) => h('option', { value: id }, name)));
    sel.value = names.has(filters.src) ? filters.src : '';
  }

  function renderSevFilter() {
    const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, 0]));
    data.alerts.forEach((a) => { if (a.severity in counts) counts[a.severity]++; });
    const chip = (value, label, n) => {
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
      chip('', 'Todas', data.alerts.length),
      ...SEV_ORDER.filter((s) => counts[s]).map((s) => chip(s, SEV[s].label, counts[s])),
    );
  }

  function matches(a) {
    if (filters.sev && a.severity !== filters.sev) return false;
    if (filters.src && a.source_id !== filters.src) return false;
    if (filters.pyme && !a.pyme) return false;
    if (filters.kev && !a.kev) return false;
    if (filters.q) {
      const hay = `${a.title} ${a.summary} ${a.source} ${a.cves.join(' ')} ${a.tags.join(' ')}`.toLowerCase();
      return filters.q.toLowerCase().split(/\s+/).filter(Boolean).every((t) => hay.includes(t));
    }
    return true;
  }

  function tag(text, cls) {
    return h('span', { class: `rounded px-1.5 py-0.5 text-[11px] font-medium ${cls}` }, text);
  }

  const ALERTS_PAGE = 25;
  let showAllAlerts = false;

  function renderAlerts() {
    const all = data.alerts.filter(matches);
    const list = showAllAlerts ? all : all.slice(0, ALERTS_PAGE);
    $('alert-count').textContent = `${all.length}/${data.alerts.length}`;
    if (!all.length) {
      $('alerts').replaceChildren(h('li', { class: 'py-8 text-center text-sm text-slate-500' },
        data.alerts.length ? 'Ninguna alerta coincide con los filtros.' : 'Sin alertas en los últimos 30 días.'));
      return;
    }
    $('alerts').replaceChildren(...list.map((a) => {
      const sev = SEV[a.severity] || SEV.info;
      const isNew = lastVisit && a.published && new Date(a.published).getTime() > lastVisit;
      const tags = [
        a.ransomware ? tag('Ransomware', 'bg-red-500/15 text-red-700 dark:text-red-300') : null,
        ...a.tags.filter((t) => t !== 'Ransomware').map((t) => tag(t,
          t === 'Explotada' ? 'bg-orange-500/15 text-orange-700 dark:text-orange-300'
                            : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300')),
        ...a.cves.slice(0, 4).map((c) => extLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}`,
          'rounded bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] text-sky-700 hover:underline dark:text-sky-300', c)),
        a.cves.length > 4 ? tag(`+${a.cves.length - 4} CVE`, 'text-slate-500') : null,
      ].filter(Boolean);

      return h('li', { class: `rounded-lg border border-l-4 border-slate-200 ${sev.border} bg-slate-50 px-3 py-2.5 dark:border-slate-800 dark:bg-slate-900` }, [
        h('div', { class: 'flex flex-wrap items-center gap-x-2 gap-y-1 text-xs' }, [
          h('span', { class: `rounded px-1.5 py-0.5 text-[11px] font-bold uppercase ${sev.badge}` }, sev.label),
          isNew ? h('span', { class: 'rounded bg-sky-500 px-1.5 py-0.5 text-[11px] font-bold uppercase text-white' }, 'Nuevo') : null,
          h('span', { class: 'font-medium text-slate-600 dark:text-slate-300' }, a.source),
          h('span', { class: 'text-slate-500', title: abs(a.published) }, `· ${rel(a.published)}`),
        ]),
        h('h3', { class: 'mt-1 text-sm font-semibold leading-snug' }, extLink(a.url, 'hover:underline', a.title)),
        a.summary ? h('p', { class: 'mt-1 line-clamp-2 text-xs text-slate-600 dark:text-slate-400', title: a.summary }, a.summary) : null,
        tags.length ? h('div', { class: 'mt-1.5 flex flex-wrap gap-1' }, tags) : null,
      ]);
    }));
    if (all.length > ALERTS_PAGE) {
      $('alerts').append(h('li', { class: 'pt-1 text-center' }, h('button', {
        type: 'button',
        class: 'rounded-md px-3 py-1.5 text-sm font-medium text-sky-600 ring-1 ring-inset ring-slate-300 hover:bg-slate-100 dark:text-sky-400 dark:ring-slate-700 dark:hover:bg-slate-800',
        onclick: () => { showAllAlerts = !showAllAlerts; renderAlerts(); },
      }, showAllAlerts ? 'Mostrar solo las 25 más recientes' : `Ver todas (${all.length})`)));
    }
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

  // ── Filtros y eventos ─────────────────────────────────────────────────────
  function saveFilters() { writeLS(LS.filters, { ...filters, q: '' }); }

  function bind() {
    const q = $('q'), src = $('src'), pyme = $('f-pyme'), kev = $('f-kev'), cloudBad = $('f-cloud-bad');
    cloudBad.checked = filters.cloudBad;
    cloudBad.addEventListener('change', () => { filters.cloudBad = cloudBad.checked; saveFilters(); data && renderCloud(); });
    pyme.checked = filters.pyme;
    kev.checked = filters.kev;
    let t;
    q.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { filters.q = q.value.trim(); data && renderAlerts(); }, 150); });
    src.addEventListener('change', () => { filters.src = src.value; saveFilters(); data && renderAlerts(); });
    pyme.addEventListener('change', () => { filters.pyme = pyme.checked; saveFilters(); data && renderAlerts(); });
    kev.addEventListener('change', () => { filters.kev = kev.checked; saveFilters(); data && renderAlerts(); });

    $('btn-refresh').addEventListener('click', load);
    $('btn-theme').addEventListener('click', toggleTheme);

    document.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName);
      if (e.key === '/' && !typing) { e.preventDefault(); q.focus(); }
      else if (e.key === 'Escape' && document.activeElement === q) { q.value = ''; filters.q = ''; q.blur(); data && renderAlerts(); }
      else if (!typing && e.key.toLowerCase() === 'r') load();
      else if (!typing && e.key.toLowerCase() === 't') toggleTheme();
    });

    // Recarga periódica + al volver a la pestaña.
    setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
    // Refresca los "hace X min" sin pedir datos.
    setInterval(() => { if (data && !document.hidden) { renderHeader(); renderBanners(); } }, 60_000);
    // Las alertas publicadas después de esta visita se marcarán como "Nuevo" la próxima vez.
    window.addEventListener('pagehide', () => writeLS(LS.lastVisit, Date.now()));
  }

  function toggleTheme() {
    const dark = document.documentElement.classList.toggle('dark');
    try { localStorage.setItem(LS.theme, dark ? 'dark' : 'light'); } catch { /* sin almacenamiento */ }
  }

  lastVisit = Number(readLS(LS.lastVisit, 0)) || 0;
  bind();
  load();
})();
