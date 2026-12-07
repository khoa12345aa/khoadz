'use strict';
/* Web SOC/UEBA: hàng đợi → điều tra alert → ghi quyết định → tra log. Giá trị từ server luôn qua esc() trước khi ghép HTML. */

const view = document.getElementById('view');
const tip = document.getElementById('tip');
/* CSP không cho thuộc tính style trong HTML. Giá trị động (chiều cao cột, màu theo mức độ) ghi ở data-css và được đặt
   bằng CSSOM (style.setProperty), cách CSP cho phép; kiểu tĩnh nằm trong app.css. */
function applyCss(root) {
  const els = root.querySelectorAll ? [...(root.matches && root.matches('[data-css]') ? [root] : []), ...root.querySelectorAll('[data-css]')] : [];
  for (const el of els) {
    for (const decl of el.dataset.css.split(';')) {
      const k = decl.indexOf(':');
      if (k > 0) el.style.setProperty(decl.slice(0, k).trim(), decl.slice(k + 1).trim());
    }
    el.removeAttribute('data-css');
  }
}
new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(applyCss))).observe(document.body, { childList: true, subtree: true });
const SEV = { critical: ['Critical', '#f0524f', '#ff8f8b'], high: ['High', '#ff9f43', '#ffbb7a'], medium: ['Medium', '#f5d046', '#f5d046'], low: ['Low', '#3fa7f5', '#7cc3f8'] };
const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
const STATUS = { new: 'New', in_progress: 'In progress', approved: 'Confirmed suspicious', rejected: 'False positive' };
const PRIORITY = { high: 'Priority', medium: 'Watchlist', low: 'Low signal' };
const PRIORITY_CLS = { high: 'badge-critical', medium: 'badge-medium', low: 'badge-low' };

let health = { agent_ready: false, alert_days: [0, 0], analyst: '', role: 'viewer' };
let me = null; // phiên đăng nhập: { user, role, csrf }
const ROLE_RANK = { viewer: 0, analyst: 1, lead: 2, admin: 3 };
const can = role => !!me && ROLE_RANK[me.role] >= ROLE_RANK[role];
let routeToken = 0;
const clock = { t: 0, start: 0, end: 0, playing: false, timer: null };
const CLOCK_KEY = 'soc-ueba-replay';
const PLAY_MS = 1500;

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const enc = encodeURIComponent;
const byId = i => document.getElementById(i);
const num = n => Number(n ?? 0).toLocaleString('en-US');
const dec = (v, d) => Number(v ?? 0).toFixed(d);
const compact = n => (n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 1 : 2).replace(/\.?0+$/, '') + 'M' : n >= 1e3 ? (n / 1e3).toFixed(n >= 1e5 ? 0 : 1).replace(/\.0$/, '') + 'k' : String(n));
const pad = n => String(n).padStart(2, '0');
const hhmm = t => `${pad(Math.floor(t % 86400 / 3600))}:${pad(Math.floor(t % 3600 / 60))}`;
const hhmmss = t => `${hhmm(t)}:${pad(t % 60)}`;
const when = t => `D${Math.floor(t / 86400)} ${hhmm(t)}`;
const zfmt = z => (z > 0 ? '+' : z < 0 ? '−' : '') + dec(Math.abs(z), 1);
const fv = v => typeof v === 'number' ? (Number.isInteger(v) ? num(v) : v.toLocaleString('en-US', { maximumFractionDigits: 3 })) : '—';
const realTime = iso => { const d = new Date(iso); return isNaN(d) ? esc(iso) : d.toLocaleString('en-US'); };

async function api(path, opts) {
  const r = await fetch('/api/' + path, { credentials: 'same-origin', ...opts });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== 'login' && path !== 'session') { me = null; drawMe(); renderLogin('Your session has expired. Please sign in again.'); throw new Error('Login required'); }
  if (!r.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `API error (${r.status})`);
  return body;
}
const postJson = (path, data) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': me ? me.csrf : '' }, body: JSON.stringify(data) });
function params(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v)) v.forEach(x => p.append(k, x));
    else if (v !== undefined && v !== null && v !== '') p.set(k, v);
  }
  return p.toString();
}
function toast(msg, err) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.setAttribute('role', 'status');
  t.textContent = msg;
  document.body.append(t);
  setTimeout(() => t.remove(), err ? 6000 : 3000);
}
const on = (sel, ev, fn) => view.querySelectorAll(sel).forEach(el => el.addEventListener(ev, fn));
const showError = e => { view.innerHTML = `<div class="panel state err">${esc(e.message)}<br><button class="u-margin-top-12px btn" id="retry">Retry</button></div>`; on('#retry', 'click', route); };
const loading = () => { view.innerHTML = '<div class="panel state">Loading data…</div>'; };
function showTip(ev, html) {
  tip.innerHTML = html; tip.hidden = false;
  const r = tip.getBoundingClientRect();
  tip.style.left = Math.min(ev.clientX + 12, innerWidth - r.width - 8) + 'px';
  tip.style.top = Math.max(ev.clientY - r.height - 10, 8) + 'px';
}
const hideTip = () => { tip.hidden = true; };
const bindTips = () => { on('[data-tip]', 'mousemove', e => showTip(e, esc(e.currentTarget.dataset.tip))); on('[data-tip]', 'mouseleave', hideTip); };

const sevBadge = s => `<span class="sev" data-css="color:${SEV[s][2]}"><i data-css="background:${SEV[s][1]}"></i>${SEV[s][0]}</span>`;
const pill = s => `<span class="pill st-${esc(s)}">${esc(STATUS[s] || s)}</span>`;
const chipHtml = (text, neg, i, act) => `<span class="chip${neg ? ' neg' : ''}">${esc(text)}<button data-${act}="${i}" aria-label="Remove filter">×</button></span>`;

/* ---------- Hàng đợi ---------- */
const dash = { tab: 2 }; // Incidents là hàng đợi chính

function ago(t, now) {
  const h = Math.round((now - t) / 3600);
  return h < 24 ? `${h} h ago` : `${Math.round(h / 24)} d ago`;
}
function queueRow(a, now) {
  const start = a.day * 86400 + a.hour * 3600;
  const many = a.n > 1 ? `<span class="pill st-in_progress">${a.n} alerts this day</span>` : '';
  return `<a class="todo" href="#/alert/${a.id}">
    ${sevBadge(a.severity)}
    <div class="todo-b"><div class="todo-t"><b class="mono">${esc(a.user)}</b><span>${esc(a.title)}</span>${many}</div>
      <div class="todo-why">${esc(a.reason)}</div>
      ${a.agent_summary ? `<div class="todo-ai">AI: ${esc(a.agent_summary)}</div>` : ''}</div>
    <div class="todo-m"><span>${ago(start + 3600, now)}</span>${pill(a.status)}</div></a>`;
}
function trendHtml(rows) {
  const max = Math.max(1, ...rows.map(r => r.n));
  return `<div class="trend">${rows.map(r => `<div data-tip="${when(r.t)} · ${r.n} alerts, ${r.critical} critical"><i data-css="height:${(r.n - r.critical) / max * 100}%;background:#3f5f8a"></i><i data-css="height:${r.critical / max * 100}%;background:#f0524f"></i></div>`).join('')}</div>
    <div class="xaxis"><span>48 h ago</span><span>peak ${max} alerts/h</span><span>now</span></div>
    <div class="u-gap-12px scale"><span><i class="u-display-inline-block u-background-f0524f"></i> Critical</span><span><i class="u-display-inline-block u-background-3f5f8a"></i> Other</span></div>`;
}
function incidentsHtml(inc) {
  const head = d => `<div class="panel-h"><h2>Incidents${d === null || d === undefined ? '' : ` · D${d}`}</h2><span class="sub">Daily queue: users with the highest decaying risk score, plus pivot hosts. Scored per day, shown after the day ends.</span></div>`;
  if (!inc || !inc.available) return `<section class="u-flex-2-1-560px panel">${head()}<div class="state">Run ml/src/risk_incidents.py to build incidents.</div></section>`;
  if (inc.day === null) return `<section class="u-flex-2-1-560px panel">${head()}<div class="state">No completed day yet. Press ▶ Play.</div></section>`;
  const users = inc.users.map(x => `<div class="u-grid-template-columns-28px-minmax-0-1fr-70px-70px urow"><span class="mono sub">#${x.rank}</span>
      <span>${x.alert_id ? `<a class="mono" href="#/alert/${enc(x.alert_id)}">${esc(x.entity)}</a>` : `<span class="mono">${esc(x.entity)}</span>`}${x.status && x.status !== 'new' ? ` <span class="pill">${esc(STATUS[x.status] || x.status)}</span>` : ''}${x.rules.length ? ` <span class="sub">· ${esc(x.rules.join(', '))}</span>` : ''}</span>
      <span class="mono num" title="Risk score">${dec(x.risk, 1)}</span><span class="mono num sub" title="ML score of the day">${x.ml_score === null ? '—' : dec(x.ml_score, 3)}</span></div>`).join('');
  const hosts = inc.hosts.map(x => `<div class="u-margin-8px-14px box">
      <div class="u-display-flex u-gap-10px u-align-items-baseline u-flex-wrap-wrap"><b class="mono">${esc(x.entity)}</b>${x.watch ? '<span class="pill">Watched host</span>' : ''}<span class="sub">${x.watch ? `Flagged in the last ${inc.watch_days} days and active again · all ${num(x.n_users)} accounts listed` : `${num(x.rare_ntlm_users)} of ${num(x.n_users)} accounts find this host unusual and used NTLM`} · score ${dec(x.host_score, 4)}</span></div>
      <div class="u-display-flex u-flex-wrap-wrap u-gap-6px">${x.accounts.map(u => `<a class="mono" href="#/alerts?user=${enc(u)}">${esc(u)}</a>`).join('')}</div></div>`).join('');
  return `<section class="u-flex-2-1-560px panel">${head(inc.day)}
    <div class="panel-b"><h3 class="u-margin-0-0-6px">Users (top ${inc.user_budget} by risk)</h3><div class="u-grid-template-columns-28px-minmax-0-1fr-70px-70px urow sub"><span></span><span>Account · rules</span><span>Risk</span><span>ML</span></div>${users || '<span class="sub">None.</span>'}</div>
    <div class="panel-b"><h3 class="u-margin-0-0-6px">Pivot hosts</h3></div>${hosts || '<div class="state">None.</div>'}</section>`;
}
function metricsHtml(m) {
  if (!m) return '';
  const h = v => v === null || v === undefined ? '—' : `${dec(v, 1)} h`;
  const t = m.mttd && m.mttd.test_priority_user_day;
  const rows = [
    ['MTTD', t ? h(t.median_hours) : '—', t ? `Median, first red team event → Priority item (test days, ${t.detected}/${t.total} user-days)` : 'Run ml/src/soc_times.py'],
    ['MTTA', h(m.mtta.median_hours), `Median, alert → first analyst action (replay time, ${m.mtta.n} alerts)`],
    ['MTTR', h(m.mttr.median_hours), `Median, alert → final decision (replay time, ${m.mttr.n} alerts)`],
  ];
  const ti = m.mttd_incident && m.mttd_incident.test, ri = m.incident;
  if (ti) rows.push(['MTTD·i', h(ti.lanl_account.median_hours), `Incident level, LANL account: first red team event → incident visible (test, ${ti.lanl_account.detected}/${ti.lanl_account.total}); CERT insider ${h(ti.cert_insider.median_hours)} (${ti.cert_insider.detected}/${ti.cert_insider.total})`]);
  if (ri) rows.push(
    ['MTTA·i', h(ri.mtta.median_hours), `Incident visible → first analyst step (replay time, ${ri.mtta.n} incidents)`],
    ['MTTR·i', h(ri.mttr.median_hours), `Incident visible → verdict, closed (replay time, ${ri.mttr.n} incidents)`],
    ['Lead', h(ri.approval_wait.median_hours), `Submitted → lead decision (replay time, ${ri.approval_wait.n} actions)`]);
  return `<section class="panel"><div class="panel-h"><h2>SOC response times</h2></div><div class="u-display-flex u-flex-direction-column u-gap-8px panel-b">${rows.map(r => `<div class="u-display-flex u-gap-10px u-align-items-baseline"><b class="u-min-width-52px mono">${r[0]}</b><b class="u-min-width-56px u-color-accent-2 mono">${r[1]}</b><span class="sub">${esc(r[2])}</span></div>`).join('')}</div></section>`;
}
async function renderDashboard(tok) {
  const [d, m, pv] = await Promise.all([api('overview?' + params({ asof: clock.t })), api('metrics').catch(() => null), api('incidents?' + params({ asof: clock.t })).catch(() => null)]);
  if (tok !== routeToken) return;
  const nInc = pv && pv.day !== null ? pv.users.length + pv.hosts.length : 0;
  const tabDefs = [[2, `Incidents (${num(nInc)})`], [0, `Hourly priority (${num(d.high_groups)})`], [1, `Hourly watchlist (${num(d.watch_total)})`]];
  const tabs = `<div class="tabs">${tabDefs.map(([i, t]) => `<button data-tab="${i}" class="${i === dash.tab ? 'on' : ''}" aria-pressed="${i === dash.tab}">${t}</button>`).join('')}</div>`;
  const maxU = Math.max(1, ...d.users.map(u => u.n));
  const maxT = Math.max(1, ...Object.values(d.tactics));
  const cards = [
    ['INCIDENTS', num(nInc), '#ff8f8b', pv && pv.day !== null ? `D${pv.day}: ${pv.users.length} users by risk + ${pv.hosts.length} pivot hosts` : 'Shown after the first day ends'],
    ['HOURLY PRIORITY', num(d.high_groups), '#ffbb7a', 'User-days with a new host pair and successful NTLM'],
    ['OPEN', num(d.open), '#e6ecf5', `Out of ${num(d.total)} alerts so far`],
    ['ANALYZED BY AGENT', num(d.analyzed), '#6fd3a5', 'Open an alert and click “Run Agent”'],
  ];
  const queue = dash.tab === 2 ? incidentsHtml(pv) : dash.tab === 0
    ? `<section class="u-flex-2-1-560px panel"><div class="panel-h"><h2>Priority</h2><span class="sub">Grouped by user and day, most severe and newest first</span><a class="u-font-size-12px ml" href="#/alerts?priority=high&status=new">View all →</a></div>
        ${d.queue.map(a => queueRow(a, d.asof)).join('') || '<div class="state">No priority alerts so far. Press ▶ Play to continue, or check the Watchlist tab.</div>'}</section>`
    : `<section class="u-flex-2-1-560px panel"><div class="panel-h"><h2>Watchlist</h2><span class="sub">${num(d.watch_total)} alerts without a new host pair using successful NTLM, showing up to 30</span><a class="u-font-size-12px ml" href="#/alerts?status=new">View all →</a></div>
        ${d.watch.map(a => queueRow(a, d.asof)).join('') || '<div class="state">No alerts.</div>'}</section>`;
  view.innerHTML = `<div class="kpis">${cards.map(k => `<div class="panel kpi"><span class="k">${k[0]}</span><div class="v"><b data-css="color:${k[2]}">${k[1]}</b></div><span class="d">${esc(k[3])}</span></div>`).join('')}</div>
    ${tabs}
    <div class="row">${queue}
      <div class="u-flex-1-1-320px col">
        ${metricsHtml(m)}
        <section class="panel"><div class="panel-h"><h2>Alerts per hour</h2></div><div class="panel-b">${trendHtml(d.trend)}</div></section>
        <section class="panel"><div class="panel-h"><h2>Users with most open alerts</h2></div><div class="u-padding-4px-14px-10px">${d.users.map(u => `<div class="u-grid-template-columns-minmax-0-1fr-28px-70px urow"><a class="mono" href="#/alerts?user=${enc(u.name)}">${esc(u.name)}</a><span class="mono num">${u.n}</span><span class="meter"><span><i data-css="width:${u.n / maxU * 100}%;background:#ff9f43"></i></span></span></div>`).join('') || '<div class="u-padding-16px state">None yet.</div>'}</div></section>
        <section class="panel"><div class="panel-h"><h2>Behaviors (MITRE)</h2></div><div class="u-display-flex u-flex-direction-column u-gap-9px panel-b">${Object.entries(d.tactics).map(([k, v]) => `<a class="tline" href="#/alerts?tactic=${enc(k)}"><span>${esc(k)}</span><i><u data-css="width:${v / maxT * 100}%"></u></i><b class="mono">${v}</b></a>`).join('') || '<span class="sub">None yet.</span>'}</div></section>
      </div>
    </div>`;
  on('[data-tab]', 'click', e => { dash.tab = +e.currentTarget.dataset.tab; route(); });
  bindTips();
}

/* ---------- Tất cả alert ---------- */
const FACETS = [['severity', 'SEVERITY'], ['priority', 'PRIORITY'], ['status', 'STATUS'], ['tactic', 'MITRE TACTIC']];
const emptySel = () => ({ severity: [], priority: [], status: [], tactic: [], user: [] });
const al = { sel: { ...emptySel(), status: ['new', 'in_progress'] }, q: '', page: 0, sort: 'time', open: { severity: true, priority: true, status: true } };

const alertFilters = () => Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => `${k}:${v}`));
const facetLabel = (k, v) => k === 'priority' ? (PRIORITY[v] || v) : k === 'severity' ? (SEV[v] ? SEV[v][0] : v) : k === 'status' ? (STATUS[v] || v) : v;
function facetValues(k, counts) {
  const fixed = k === 'priority' ? Object.keys(PRIORITY) : k === 'severity' ? SEV_ORDER : k === 'status' ? Object.keys(STATUS) : Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
  return [...new Set([...fixed, ...al.sel[k]])];
}
const alertRow = a => `<div class="tr">
    <span class="u-color-muted u-font-size-12px mono">D${a.day} ${pad(a.hour)}:00</span>
    <span><a class="u-font-size-12px mono" href="#/alert/${a.id}">${esc(a.short)}</a></span>${sevBadge(a.severity)}
    <span class="u-font-size-12px mono">${esc(a.user)}</span>
    <span class="u-font-size-12px u-color-text-2 mono">${esc(a.src)} → ${esc(a.dst)}</span>
    <span title="${esc(a.desc)}">${esc(a.title)}</span>
    <code class="u-color-accent-2 u-font-size-11px">${esc(a.mitre.technique_id)}</code>
    <span class="u-font-size-12px mono num">${dec(a.score, 3)}</span>${pill(a.status)}</div>`;
async function renderAlerts(tok) {
  const d = await api('alerts?' + params({ q: al.q, f: alertFilters(), page: al.page, sort: al.sort, asof: clock.t }));
  if (tok !== routeToken) return;
  const chips = Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => ({ k, v })));
  const pages = Math.max(1, Math.ceil(d.total / d.size));
  view.innerHTML = `
    <div class="u-gap-10px chips"><h1>All alerts</h1><span class="u-font-size-12px mono sub">${num(d.total)} matches</span>
      <div class="ml"><a class="btn" href="/api/alerts.csv?${params({ q: al.q, f: alertFilters(), asof: clock.t })}">Export CSV</a></div></div>
    <div class="bar-filters"><label class="q"><span>SEARCH</span><input id="aq" value="${esc(al.q)}" placeholder="user, host, alert ID… then Enter" aria-label="Search alerts"></label>
      ${chips.map((c, i) => chipHtml(`${c.k}: ${facetLabel(c.k, c.v)}`, false, i, 'rmc')).join('')}
      ${chips.length || al.q ? '<button class="btn link" id="clearF">Clear all</button>' : ''}</div>
    <div class="row"><aside class="panel facets" aria-label="Filters">${FACETS.map(([k, title]) => `<div class="facet">
      <button data-open="${k}" aria-expanded="${!!al.open[k]}"><span>${title}</span>${al.sel[k].length ? `<span class="badge">${al.sel[k].length}</span>` : ''}<svg class="ml" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" data-css="transform:rotate(${al.open[k] ? 180 : 0}deg)" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
      ${al.open[k] ? `<div class="items" role="group" aria-label="${title}">${facetValues(k, d.facets[k]).map(v => `<label><input type="checkbox" class="rd" data-facet="${k}" value="${esc(v)}" ${al.sel[k].includes(v) ? 'checked' : ''}>${k === 'severity' && SEV[v] ? `<i data-css="background:${SEV[v][1]}"></i>` : ''}<span class="txt" title="${esc(v)}">${esc(facetLabel(k, v))}</span><span class="n">${num(d.facets[k][v] || 0)}</span></label>`).join('')}</div>` : ''}
    </div>`).join('')}</aside>
    <section class="u-flex-4-1-600px u-overflow-hidden panel alerts">
      <div class="toolbar"><label class="ml">Sort: <select id="sortS"><option value="time" ${al.sort === 'time' ? 'selected' : ''}>time ↓</option><option value="score" ${al.sort === 'score' ? 'selected' : ''}>score ↓</option></select></label></div>
      <div class="tbl"><div class="tr head"><span>TIME</span><span>ID</span><span>SEVERITY</span><span>USER</span><span>SOURCE → DEST</span><span>ALERT NAME</span><span>MITRE</span><span class="num">SCORE</span><span>STATUS</span></div>
      ${d.rows.map(alertRow).join('') || '<div class="state">No alerts match the filters.</div>'}</div>
      <div class="pager"><button class="btn sm" id="pPrev" ${al.page ? '' : 'disabled'}>← Prev</button>Page ${al.page + 1} / ${pages}<button class="btn sm" id="pNext" ${al.page + 1 < pages ? '' : 'disabled'}>Next →</button></div>
    </section></div>`;
  const go = () => { al.page = 0; route(); };
  on('#aq', 'keydown', e => { if (e.key === 'Enter') { al.q = e.target.value.trim(); go(); } });
  on('[data-open]', 'click', e => { const k = e.currentTarget.dataset.open; al.open[k] = !al.open[k]; route(); });
  on('[data-facet]', 'change', e => { const k = e.target.dataset.facet, v = e.target.value; al.sel[k] = e.target.checked ? [...al.sel[k], v] : al.sel[k].filter(x => x !== v); go(); });
  on('[data-rmc]', 'click', e => { const c = chips[+e.currentTarget.dataset.rmc]; al.sel[c.k] = al.sel[c.k].filter(x => x !== c.v); go(); });
  on('#clearF', 'click', () => { al.sel = emptySel(); al.q = ''; go(); });
  on('#sortS', 'change', e => { al.sort = e.target.value; go(); });
  on('#pPrev', 'click', () => { al.page--; route(); });
  on('#pNext', 'click', () => { al.page++; route(); });
}

/* ---------- Điều tra một alert ---------- */
function evidenceHtml(ev, a) {
  const link = (field, value) => `#/logs?${params({ [field]: value, ...(field === 'user' ? {} : { user: a.user }), day: a.day, h1: a.hour, h2: a.hour + 1 })}`;
  const rows = ev.edges.map(e => `<div class="tr"><span>${esc(e.src)} → ${esc(e.dst)}</span><span>${esc(e.clock)}</span><span class="num">${num(e.n)}</span><span>${esc(e.auth.join(', '))}</span><span data-css="white-space:normal;font-family:inherit;color:${e.is_new || e.ntlm_success ? 'var(--high-fg)' : 'var(--muted)'}">${esc(e.flags.join(' · ') || 'Known host pair')}</span></div>`).join('');
  return `<section class="panel"><div class="panel-h"><h2>1. Evidence and IOCs</h2><span class="badge-sev ${PRIORITY_CLS[ev.priority]}">${esc(ev.priority_label)}</span><span class="sub ml">Extracted from logs in the alert hour</span></div>
    <div class="u-display-flex u-flex-direction-column u-gap-10px panel-b">
      <span>${esc(ev.basis)}. ${num(ev.total_edges)} host pairs, ${num(ev.new_edges)} new.${ev.truncated ? ' Only the first 10,000 events were considered.' : ''}</span>
      ${ev.iocs.length ? `<div><span class="sub">Candidate IOCs, to be verified by an analyst</span><div class="u-margin-top-6px chips">${ev.iocs.map(i => `<a class="rchip" title="${esc(i.why)}" href="${link(i.field, i.value)}">${esc(i.type)}: ${esc(i.value)}</a>`).join('')}</div></div>` : ''}
      ${rows ? `<div class="tbl evd"><div class="tr head"><span>HOST PAIR</span><span>FIRST SEEN</span><span class="num">COUNT</span><span>AUTH</span><span>SIGNALS</span></div>${rows}</div>` : '<span class="sub">No logons between two different hosts in this hour.</span>'}
      ${ev.identity_changes.length ? `<div class="sub">Other identities used: ${ev.identity_changes.map(x => `${esc(x.dst_user)} (${esc(x.src)} → ${esc(x.dst)}, ${x.n}x)`).join('; ')}</div>` : ''}
      <div><button class="btn sm" id="showTrace">Show logon path</button><div id="traceBox" class="u-margin-top-10px"></div></div>
    </div></section>`;
}
function traceHtml(t) {
  const nodes = t.nodes.length ? `<div class="path">${t.nodes.map((n, i) => `<div>${i ? `<div class="edge ${esc(n.level)}"><span>${esc(n.edge)}</span><span class="ln"><i></i><svg width="8" height="10" viewBox="0 0 8 10" aria-hidden="true"><path d="M0 0l8 5-8 5z" fill="currentColor"/></svg></span><span class="tm">${esc(n.time)}</span></div>` : ''}<div class="node ${i ? esc(n.level) : 'start'}"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1"/><path d="M8 20h8M12 16v4"/></svg><b>${esc(n.name)}</b><span>${esc(n.role)}</span></div></div>`).join('')}</div>` : '';
  return `<div class="u-margin-bottom-8px sub">${esc(t.summary)} · ${num(t.events)} events in the hour${t.truncated ? ' (first 10,000 only)' : ''}</div>${nodes}`;
}
function agentHtml(d) {
  const x = d.agent_analysis, run = d.agent_run;
  const steps = !run ? '' : `<ol class="u-margin-0 u-padding-0 u-list-style-none">${run.steps.map(s => `<li class="u-grid-template-columns-minmax-0-1fr-70px hop"><div class="u-display-flex u-flex-direction-column u-gap-3px u-min-width-0"><span class="u-font-weight-500">${esc(s.title)}</span><span class="u-overflow-wrap-anywhere mono sub">${esc(s.detail)}</span></div><span class="mono sub num">${num(s.ms)} ms</span></li>`).join('')}</ol>
    <span class="sub">${esc(run.model)} · ${run.rounds} rounds · ${num(run.tokens.input + run.tokens.output)} tokens · ${realTime(run.ts)}</span>`;
  let body = `<div class="box"><span class="prose">${health.agent_ready ? 'Not analyzed yet. The Agent only explains and recommends; the analyst makes the final decision.' : 'AI Agent is not configured (missing LLM_API_KEY).'}</span></div>`;
  if (x) {
    const conf = Number(x.confidence);
    body = `<div class="u-flex-direction-row u-align-items-center u-gap-10px box"><b class="u-color-f7bd75">${esc(x.summary)}</b>${isNaN(conf) ? '' : `<span class="u-font-size-12px u-white-space-nowrap mono ml">confidence ${dec(conf, 2)}</span>`}</div>
      <p class="prose">${esc(x.explanation)}</p>${x.recommended_action ? `<div><span class="sub">Recommendation</span><p class="prose">${esc(x.recommended_action)}</p></div>` : ''}`;
  }
  return `<section class="u-border-color-2c3d5c panel"><div class="panel-h"><h2>2. Agent analysis</h2>${(x ? can('admin') : can('analyst')) ? `<button class="btn primary ml" id="runAgent" ${health.agent_ready ? '' : 'disabled'}>${x ? 'Re-run' : 'Run Agent'}</button>` : ''}</div><div class="u-display-flex u-flex-direction-column u-gap-12px panel-b">${body}${steps}</div></section>`;
}
const AUDIT_NOTE = a => a.action === 'agent' ? `Agent analysis: ${a.note}` : `${STATUS[a.from] || a.from} → ${STATUS[a.to] || a.to}${a.note ? ` · "${a.note}"` : ''}`;
function decisionHtml(d, a) {
  const decided = a.status === 'approved' || a.status === 'rejected';
  return `<section class="panel"><div class="panel-h"><h2>3. Analyst decision</h2></div><div class="u-display-flex u-flex-direction-column u-gap-10px panel-b">
    ${!can('analyst') ? `<div class="box"><b>${esc(STATUS[a.status] || a.status)}</b><span class="sub">Your role (${esc(me ? me.role : 'viewer')}) is read-only. An analyst records decisions.</span></div>` : decided ? `<div class="u-flex-direction-row u-align-items-center u-flex-wrap-wrap u-gap-12px box"><b>${esc(STATUS[a.status])}</b><span>by <code>${esc(d.reviewed_by)}</code> at ${realTime(d.reviewed_at)}</span><button class="btn ml" id="undo">Undo</button></div>` : `
    <label class="u-display-flex u-flex-direction-column u-gap-6px"><span class="sub">Note (saved to the audit log)</span><textarea id="note" rows="3" maxlength="2000"></textarea></label>
    <div class="u-display-flex u-flex-wrap-wrap u-gap-8px u-align-items-center"><button class="btn big primary" data-st="approved">Confirm suspicious</button><button class="btn big danger" data-st="rejected">False positive</button>${a.status === 'new' ? '<button class="btn big" data-st="in_progress">Take ownership</button>' : ''}<span class="sub">The system only records the decision. It takes no action on accounts or hosts.</span></div>`}
    <div class="tbl audit"><div class="tr head"><span>TIME</span><span>ACTOR</span><span>AUDIT LOG</span></div>
      <div class="tr"><span class="u-color-muted mono">D${a.day} ${pad(a.hour)}:00</span><code>system</code><span>Alert created, score ${dec(a.score, 4)} (${esc(a.severity)})</span></div>
      ${d.audit.map(x => `<div class="tr"><span class="u-color-muted mono">${realTime(x.ts)}</span><code>${esc(x.actor)}</code><span>${esc(AUDIT_NOTE(x))}</span></div>`).join('')}</div></div></section>`;
}
function technicalHtml(d, a) {
  const f = d.features;
  const scores = [['ECOD', f.score_ecod, '50% weight'], ['Isolation Forest', f.score_if, '50% weight'], ['Statistical baseline', f.score_stat, 'reference'], ['Autoencoder', f.score_ae, 'reference'], ['Rule', f.score_rule, 'reference']];
  const maxN = Math.max(1, ...d.history.map(x => x.n));
  const zc = z => Math.abs(z) >= 10 ? 'var(--critical-fg)' : Math.abs(z) >= 3 ? 'var(--high-fg)' : 'var(--text-2)';
  return `<details class="panel"><summary>Technical details: model scores, features vs baseline, user history</summary><div class="u-display-flex u-flex-direction-column u-gap-16px panel-b">
    <div>${scores.map(s => `<div class="score"><span>${s[0]} <span class="sub">· ${s[2]}</span></span><div class="t"><i data-css="width:${(s[1] || 0) * 100}%"></i></div><b>${dec(s[1], 3)}</b></div>`).join('')}</div>
    ${d.table.length ? `<div><div class="u-margin-bottom-4px sub">${d.baseline_source === 'peer' ? 'User has too little history, using the peer group' : 'Z is computed on the log scale for count features, as in the model'}</div><div class="tbl ft"><div class="tr head"><span>FEATURE</span><span class="num">VALUE</span><span class="num">USER BASELINE</span><span class="num">PEERS</span><span class="num">Z-SCORE</span></div>
      ${d.table.map(r => `<div class="tr"><span>${esc(r.name)}</span><span class="u-font-weight-600 num">${fv(r.value)}</span><span class="u-color-muted num">${fv(r.user)}</span><span class="u-color-muted num">${fv(r.peer)}</span><span class="num" data-css="color:${zc(r.z)}">${zfmt(r.z)}</span></div>`).join('')}</div></div>` : ''}
    <div><div class="u-margin-bottom-6px sub">Daily events for ${esc(a.user)}</div><div class="bars">${d.history.map(x => `<div><span>${compact(x.n)}</span><i class="${x.day === a.day ? 'hit' : ''}" data-css="height:${Math.max(2, Math.round(Math.sqrt(x.n / maxN) * 120))}px"></i></div>`).join('')}</div>
      <div class="u-margin-top-4px bar-x">${d.history.map(x => `<span>D${x.day}</span>`).join('')}</div></div>
    <div><div class="u-margin-bottom-4px sub">${num(d.events_total)} events in the alert hour, last 8 shown</div><div class="tbl ev"><div class="tr head"><span>TIME</span><span>SRC</span><span>DST</span><span>AUTH</span><span>LOGON</span><span>ORIENT.</span><span>RESULT</span></div>
      ${d.events.map(e => `<div class="tr"><span class="u-color-muted">${hhmmss(e.time)}</span><span>${esc(e.src_comp)}</span><span>${esc(e.dst_comp)}</span><span>${esc(e.auth_type)}</span><span>${esc(e.logon_type)}</span><span>${esc(e.auth_orient)}</span><span data-css="color:${e.success ? 'var(--text-2)' : 'var(--critical-fg)'}">${e.success ? 'Success' : 'Fail'}</span></div>`).join('')}</div></div>
  </div></details>`;
}
function incidentBoxHtml(inc) {
  if (!inc) return '';
  return `<section class="panel"><div class="panel-h"><h2>Daily incident</h2><span class="sub">This user was ranked #${inc.rank} of the day by the decaying risk score. The window below is the user's highest-scoring hour of D${inc.day}.</span></div>
    <div class="panel-b facts"><div><span>Rank (D${inc.day})</span><b>#${inc.rank}</b></div><div><span>Risk score</span><b>${dec(inc.risk, 1)}</b></div><div><span>Daily ML score</span><b>${inc.ml_userday_score === null ? '—' : dec(inc.ml_userday_score, 4)}</b></div><div><span>Daily rules</span><b>${esc((inc.rules || []).join(', ') || 'none')}</b></div></div></section>`;
}
async function renderInvestigate(tok, id) {
  const d = await api('alerts/' + enc(id));
  if (tok !== routeToken) return;
  const a = d.alert, f = d.features;
  view.innerHTML = `
    <div class="u-gap-12px chips"><a href="#/">← Queue</a><h1 class="u-font-size-20px">${esc(a.title)}</h1><span class="badge-sev badge-${a.severity}">${a.severity.toUpperCase()}</span>${pill(a.status)}
      <div class="ml"><a class="btn" href="#/logs?${params({ user: a.user, day: a.day, h1: a.hour, h2: a.hour + 1 })}">Search logs for this hour</a></div></div>
    <div class="facts"><div><span>User</span><b>${esc(a.user)}</b></div><div><span>Window</span><b>D${a.day} ${pad(a.hour)}:00–${pad(a.hour + 1)}:00</b></div><div><span>Main source → dest</span><b>${esc(a.src)} → ${esc(a.dst)}</b></div><div><span>Anomaly score</span><b class="u-color-critical-fg">${dec(a.score, 4)}</b></div><div><span>Alert ID</span><b title="${esc(a.id)}">${esc(a.short)}</b></div></div>
    ${incidentBoxHtml(d.incident)}
    <div class="row"><div class="u-flex-3-1-560px col">${evidenceHtml(d.evidence, a)}${agentHtml(d)}${decisionHtml(d, a)}${technicalHtml(d, a)}</div>
      <div class="u-flex-1-1-300px col">
        <section class="panel"><div class="panel-h"><h2>MITRE ATT&amp;CK</h2></div><div class="panel-b"><div class="box"><div><code class="u-color-accent-2">${esc(a.mitre.technique_id)}</code> <b>${esc(a.mitre.technique_name)}</b></div><span class="sub">${esc(a.mitre.tactic)}</span><span class="u-font-size-12px u-color-text-2">Suggested from the rule and top feature: ${esc(f.top_feature)}</span></div></div></section>
        <section class="panel"><div class="panel-h"><h2>Matched rule</h2></div><div class="u-display-flex u-flex-direction-column u-gap-8px panel-b">${d.rule ? `<span><span class="rchip">${esc(d.rule.id)}</span></span><span class="prose">${esc(d.rule.description)}</span><span class="sub">Possible false positives: ${esc(d.rule.falsepositives.join('; '))}</span>` : '<span class="sub">Detected by the model only. No rule matched.</span>'}</div></section>
      </div></div>`;
  const decide = async (status, note) => { try { await postJson('alerts/status', { ids: [a.id], status, note, asof: clock.t }); toast(`Saved: ${STATUS[status]}`); route(); } catch (e) { toast(e.message, true); } };
  on('[data-st]', 'click', e => decide(e.currentTarget.dataset.st, document.getElementById('note').value));
  on('#undo', 'click', () => decide('new', 'Decision undone'));
  on('#showTrace', 'click', async e => {
    const b = e.currentTarget, box = document.getElementById('traceBox');
    b.disabled = true; b.textContent = 'Building path…';
    try { box.innerHTML = traceHtml(await api('trace?alert=' + enc(a.id))); b.remove(); } catch (err) { toast(err.message, true); b.disabled = false; b.textContent = 'Show logon path'; }
  });
  on('#runAgent', 'click', async e => {
    const force = !!d.agent_analysis;
    if (force && !confirm('Re-running the Agent will incur another API charge. Continue?')) return;
    const b = e.currentTarget;
    b.disabled = true; b.textContent = 'Analyzing…';
    try { await postJson(`alerts/${enc(a.id)}/agent`, { force }); toast('Agent analysis complete'); route(); } catch (err) { toast(err.message, true); b.disabled = false; b.textContent = force ? 'Re-run' : 'Run Agent'; }
  });
}

/* ---------- Tra log ---------- */
const lg = { q: '', filters: [], day: null, h1: 0, h2: 24, page: 0, open: -1, editing: null, edVals: [], edOp: 'is' };
const LOG_FIELD_NAMES = ['user', 'dst_user', 'src_comp', 'dst_comp', 'auth_type', 'logon_type', 'auth_orient', 'success'];
const logQuery = () => ({ q: lg.q, f: lg.filters.filter(x => !x.neg).map(x => `${x.f}:${x.v}`), nf: lg.filters.filter(x => x.neg).map(x => `${x.f}:${x.v}`), day: lg.day, h1: lg.day === null ? undefined : lg.h1, h2: lg.day === null ? undefined : lg.h2, asof: clock.t });
function timeControls() {
  const hours = (sel, from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i).map(h => `<option value="${h}" ${h === sel ? 'selected' : ''}>${pad(h)}:00</option>`).join('');
  return `<select id="lDay" aria-label="Day"><option value="">All days</option>${Array.from({ length: 30 }, (_, d) => `<option value="${d}" ${d === lg.day ? 'selected' : ''}>D${d}</option>`).join('')}</select>
    ${lg.day === null ? '' : `<select id="lH1" aria-label="From hour">${hours(lg.h1, 0, 23)}</select><select id="lH2" aria-label="To hour">${hours(lg.h2, 1, 24)}</select>`}`;
}
function docsHtml(d) {
  const max = Math.max(1, ...d.histogram.map(b => b.n));
  const peak = d.histogram.reduce((a, b) => b.n > a ? b.n : a, 0);
  const n = d.histogram.length, step = n > 1 ? [0, .25, .5, .75, 1] : [0];
  const lbl = d.step >= 86400 ? t => 'D' + Math.floor(t / 86400) : hhmm;
  const pages = Math.max(1, Math.min(200, Math.ceil(d.total / d.size)));
  return `<section class="u-display-flex u-flex-direction-column u-gap-8px panel panel-b"><div><span class="big-n">${num(d.total)}</span> <span class="u-font-size-12px sub">records · ${d.step >= 86400 ? '1 day' : d.step >= 3600 ? '1 hour' : d.step / 60 + ' min'} per bar</span></div>
      <div class="histo">${d.histogram.map(b => `<div class="${b.n === peak && peak ? 'peak' : ''}" data-css="height:${b.n ? Math.max(2, b.n / max * 100) : 0}%" data-tip="${when(b.t)} · ${num(b.n)}"></div>`).join('')}</div>
      <div class="xaxis">${n ? step.map(f => `<span>${lbl(d.histogram[Math.round(f * (n - 1))].t)}</span>`).join('') : ''}</div></section>
    <section class="u-overflow-hidden panel"><div class="tbl logs-t"><div class="tr head"><span></span><span>TIME</span><span>SRC_USER</span><span>DST_USER</span><span>SRC</span><span>DST</span><span>AUTH</span><span>LOGON</span><span>ORIENT.</span><span>RESULT</span></div>
      ${d.rows.map((r, i) => `<div class="u-border-bottom-1px-solid-line-soft"><div class="u-border-0 tr"><button class="expand" data-doc="${i}" aria-expanded="${lg.open === i}" aria-label="Expand record">${lg.open === i ? '▾' : '▸'}</button>
        <span class="u-color-muted">D${r.day} ${hhmmss(r.time)}</span><span title="${esc(r.user)}">${esc(r.user)}</span><span title="${esc(r.dst_user)}" data-css="color:${r.user !== r.dst_user ? 'var(--high-fg)' : 'inherit'}">${esc(r.dst_user)}</span><span>${esc(r.src_comp)}</span><span>${esc(r.dst_comp)}</span><span>${esc(r.auth_type)}</span><span>${esc(r.logon_type)}</span><span>${esc(r.auth_orient)}</span><span data-css="color:${r.success ? 'var(--text-2)' : 'var(--critical-fg)'}">${r.success ? 'Success' : 'Fail'}</span></div>
        ${lg.open === i ? `<pre class="doc">${esc(JSON.stringify(r, null, 2))}</pre>` : ''}</div>`).join('') || '<div class="state">No matching records.</div>'}</div>
      <div class="pager"><button class="btn sm" id="lPrev" ${lg.page ? '' : 'disabled'}>← Prev</button>Page ${lg.page + 1} / ${num(pages)}<button class="btn sm" id="lNext" ${lg.page + 1 < pages ? '' : 'disabled'}>Next →</button></div></section>`;
}
async function renderLogs(tok) {
  const docs = await api('logs?' + params({ ...logQuery(), page: lg.page }));
  if (tok !== routeToken) return;
  const edit = lg.editing ? `<div class="editor"><code class="u-color-accent-2 u-font-weight-600 u-font-size-12px">${esc(lg.editing)}</code><select id="edOp"><option value="is">is</option><option value="not" ${lg.edOp === 'not' ? 'selected' : ''}>is not</option></select><select id="edV" class="u-min-width-160px mono">${lg.edVals.map(o => `<option value="${esc(o.v)}">${esc(o.v)}  (${num(o.n)})</option>`).join('')}</select><button class="btn sm cta" id="edOk">Apply</button><button class="btn sm" id="edNo">Cancel</button></div>` : '<span class="u-font-size-12px u-color-dim sub">Click a field on the left to add a filter</span>';
  view.innerHTML = `
    <h1>Authentication log search</h1>
    <div class="bar-filters"><label class="u-flex-basis-340px q"><span>SEARCH</span><input id="lq" value="${esc(lg.q)}" placeholder="value prefix in any field, e.g. C586" aria-label="Search logs"></label>${timeControls()}<button class="btn cta" id="lGo">Search</button></div>
    <div class="chips"><span class="lbl">Filters</span>${lg.filters.map((x, i) => chipHtml(`${x.neg ? 'NOT ' : ''}${x.f}: ${x.v}`, x.neg, i, 'rml')).join('')}${edit}</div>
    <div class="row"><aside class="panel fields" aria-label="Fields"><span class="ttl">FIELDS</span>${LOG_FIELD_NAMES.map(f => `<button data-field="${f}" class="${lg.editing === f ? 'on' : ''}" aria-pressed="${lg.editing === f}"><code>${f}</code><span class="n">${docs.distinct[f] !== undefined ? num(docs.distinct[f]) : ''}</span></button>`).join('')}</aside>
      <div class="u-flex-4-1-600px col">${docsHtml(docs)}</div></div>`;
  const go = () => { lg.page = 0; lg.open = -1; route(); };
  const search = () => { lg.q = document.getElementById('lq').value.trim(); go(); };
  on('#lGo', 'click', search);
  on('#lq', 'keydown', e => { if (e.key === 'Enter') search(); });
  on('#lDay', 'change', e => { lg.day = e.target.value === '' ? null : +e.target.value; lg.h1 = 0; lg.h2 = 24; go(); });
  on('#lH1', 'change', e => { lg.h1 = +e.target.value; if (lg.h2 <= lg.h1) lg.h2 = lg.h1 + 1; go(); });
  on('#lH2', 'change', e => { lg.h2 = +e.target.value; if (lg.h1 >= lg.h2) lg.h1 = lg.h2 - 1; go(); });
  on('[data-rml]', 'click', e => { lg.filters.splice(+e.currentTarget.dataset.rml, 1); go(); });
  on('[data-doc]', 'click', e => { const i = +e.currentTarget.dataset.doc; lg.open = lg.open === i ? -1 : i; route(); });
  on('#lPrev', 'click', () => { lg.page--; lg.open = -1; route(); });
  on('#lNext', 'click', () => { lg.page++; lg.open = -1; route(); });
  on('[data-field]', 'click', async e => {
    const f = e.currentTarget.dataset.field;
    try { lg.edVals = await api('logs/values?' + params({ field: f, ...logQuery() })); lg.editing = f; lg.edOp = 'is'; route(); } catch (err) { toast(err.message, true); }
  });
  on('#edOp', 'change', e => { lg.edOp = e.target.value; });
  on('#edNo', 'click', () => { lg.editing = null; route(); });
  on('#edOk', 'click', () => {
    const v = document.getElementById('edV').value;
    if (v) lg.filters = lg.filters.filter(x => !(x.f === lg.editing && x.v === v)).concat([{ f: lg.editing, v, neg: lg.edOp === 'not' }]);
    lg.editing = null; go();
  });
  bindTips();
}

/* ---------- Điều hướng và đồng hồ phát lại ---------- */
function applyLogParams(p) {
  if (![...p.keys()].length) return;
  lg.filters = LOG_FIELD_NAMES.filter(f => p.get(f)).map(f => ({ f, v: p.get(f), neg: false }));
  lg.day = p.get('day') ? +p.get('day') : null;
  lg.h1 = p.get('h1') ? +p.get('h1') : 0;
  lg.h2 = p.get('h2') ? +p.get('h2') : 24;
  lg.q = ''; lg.page = 0; lg.open = -1; lg.editing = null;
}
function applyAlertParams(p) {
  if (![...p.keys()].length) return;
  al.sel = emptySel();
  for (const k of Object.keys(al.sel)) if (p.get(k)) al.sel[k] = [p.get(k)];
  al.q = p.get('q') || ''; al.page = 0;
}
const currentPage = () => (location.hash.slice(1).split('?')[0].split('/').filter(Boolean)[0]) || 'dashboard';
function drawClock() {
  document.getElementById('clockText').textContent = `D${Math.floor(clock.t / 86400)} ${hhmm(clock.t)}`;
  document.getElementById('clkPlay').textContent = clock.playing ? '⏸ Pause' : '▶ Play';
  document.getElementById('clkStep').disabled = clock.t >= clock.end;
  try { localStorage.setItem(CLOCK_KEY, String(clock.t)); } catch (_) { /* chỉ là tiện ích, bỏ qua */ }
}
function stopClock() { clock.playing = false; clearInterval(clock.timer); clock.timer = null; }
function setClock(t) {
  clock.t = Math.max(clock.start, Math.min(t, clock.end));
  if (clock.t >= clock.end) stopClock();
  drawClock();
  // Khi đang chạy chỉ vẽ lại hàng đợi, để không xoá ghi chú hay ô lọc đang nhập ở màn khác
  const page = currentPage();
  if (page === 'dashboard' || (!clock.playing && (page === 'alerts' || page === 'logs' || page === 'incidents'))) route();
}
function startClock() {
  stopClock();
  clock.playing = true;
  clock.timer = setInterval(() => setClock(clock.t + 3600), PLAY_MS);
  drawClock();
}
function initClock() {
  const [a, b] = health.alert_days;
  clock.start = a * 86400; clock.end = (b + 1) * 86400;
  document.getElementById('clkReset').textContent = `Back to D${a}`;
  let saved = NaN;
  try { saved = parseInt(localStorage.getItem(CLOCK_KEY), 10); } catch (_) { /* dùng mặc định */ }
  clock.t = saved >= clock.start && saved <= clock.end ? saved : clock.start + 86400;
  byId('clkPlay').addEventListener('click', () => { clock.playing ? stopClock() : startClock(); drawClock(); });
  byId('clkStep').addEventListener('click', () => { stopClock(); setClock(clock.t + 3600); });
  byId('clkReset').addEventListener('click', () => { stopClock(); setClock(clock.start); });
  byId('clkEnd').addEventListener('click', () => { stopClock(); setClock(clock.end); });
  drawClock();
}
async function renderCert(tok) {
  const d = await api('cert');
  if (tok !== routeToken) return;
  if (!d.available) { view.innerHTML = '<div class="panel state">Run ml/src/cert_eval2.py to produce CERT results.</div>'; return; }
  const tbl = (cols, rows) => `<div class="tbl" data-css="--cols:${cols.length}"><div class="tr head" data-css="grid-template-columns:repeat(${cols.length},minmax(0,1fr))">${cols.map(c => `<span>${esc(c)}</span>`).join('')}</div>${rows.map(r => `<div class="tr" data-css="grid-template-columns:repeat(${cols.length},minmax(0,1fr))">${cols.map(c => `<span class="u-white-space-normal">${esc(r[c] ?? '')}</span>`).join('')}</div>`).join('')}</div>`;
  const selCols = ['ứng viên', 'PR-AUC validation', 'ROC-AUC validation', 'ghi chú'];
  const testCols = ['mô hình', 'PR-AUC', 'ROC-AUC', 'lift', 'alert/ngày', 'insider bắt ở ngưỡng', 'top 2/ngày', 'top 5/ngày'];
  const [g, lo, hi] = d.gain_val;
  view.innerHTML = `<div class="u-gap-12px chips"><h1 class="u-font-size-20px">Insider threat (CERT r4.2)</h1></div>
    <section class="panel"><div class="panel-h"><h2>About this dataset</h2></div><div class="panel-b prose">
      1,000 simulated employees, 5 log sources (logon, USB, file, email, web), 70 insiders in 3 scenarios. Unsupervised: labels are only used to choose the model on validation and to evaluate.
      Only aggregate metrics are shown (dataset licence). Test days (from 2010-09-01) have been looked at before, so treat them as optimistic.</div></section>
    <section class="panel"><div class="panel-h"><h2>Model selected on validation: ${esc(d.selected)}</h2><span class="sub">Gain over the previous model: ${dec(g, 4)} PR-AUC, 95% CI [${dec(lo, 4)}, ${dec(hi, 4)}]</span></div><div class="panel-b">${tbl(selCols, d.selection)}</div></section>
    <section class="panel"><div class="panel-h"><h2>Test results (seen)</h2><span class="sub">KB1 USB + upload after hours · KB2 slow data theft before leaving · KB3 disgruntled admin</span></div><div class="panel-b">${tbl(testCols, d.test)}</div></section>`;
}
/* ---------- Incident SOC, duyệt hai người, IOC, kiểm toán (giai đoạn 5–6) ---------- */
const soc = { dataset: 'lanl', day: '', status: '', page: 0 };
const INC_STATUS = { new: 'New', investigating: 'Investigating', closed: 'Closed' };
const VERDICT = { true_positive: 'True positive', false_positive: 'False positive', benign: 'Benign (expected activity)' };
const ACT_STATUS = { proposed: 'Proposed', pending: 'Waiting for lead', approved: 'Approved', rejected: 'Rejected' };
const ACTION_TYPES = { block_host: 'Block host traffic', revoke_credentials: 'Revoke credentials', lock_account: 'Lock account', restrict_usb: 'Restrict USB ports', block_outbound: 'Filter outbound traffic', filter_email: 'Filter outbound email', monitor_account: 'Monitor account', monitor_host: 'Monitor host connections' };
const socAsof = ds => ds === 'lanl' ? clock.t : undefined; // đồng hồ phát lại chỉ áp cho LANL
const actPill = s => `<span class="pill act-${esc(s)}">${esc(ACT_STATUS[s] || s)}</span>`;
const incPill = s => `<span class="pill inc-${esc(s || 'new')}">${esc(INC_STATUS[s || 'new'] || s)}</span>`;
const who = x => x ? `<code>${esc(x.by)}</code>` : '<span class="sub">—</span>';

async function renderSocIncidents(tok) {
  const d = await api('soc/incidents?' + params({ dataset: soc.dataset, day: soc.day, status: soc.status, page: soc.page, asof: socAsof(soc.dataset) }));
  if (tok !== routeToken) return;
  const pages = Math.max(1, Math.ceil(d.total / 50));
  view.innerHTML = `<div class="chips gap12"><h1>Incidents</h1><span class="mono sub">${num(d.total)} incidents</span></div>
    <div class="tabs">${[['lanl', 'LANL (lateral movement)'], ['cert', 'CERT r4.2 (insider)']].map(([k, t]) => `<button data-ds="${k}" class="${soc.dataset === k ? 'on' : ''}" aria-pressed="${soc.dataset === k}">${t}</button>`).join('')}</div>
    <div class="bar-filters"><label class="q"><span>DAY</span><input id="sDay" inputmode="numeric" value="${esc(soc.day)}" placeholder="all days" aria-label="Day"></label>
      <select id="sSt" aria-label="Status"><option value="">All statuses</option>${Object.entries(INC_STATUS).map(([k, v]) => `<option value="${k}" ${soc.status === k ? 'selected' : ''}>${v}</option>`).join('')}</select>
      <span class="sub">${soc.dataset === 'lanl' ? 'LANL follows the replay clock: an incident appears when its day has ended.' : 'CERT is not replayed: all days are listed. Employee IDs stay on this machine (dataset licence).'}</span></div>
    <section class="panel ovh"><div class="tbl soc-inc"><div class="tr head"><span>DAY</span><span>RANK</span><span>ENTITY</span><span class="num">RISK</span><span>PLAYBOOK</span><span class="num">CONFIDENCE</span><span>CONTAINMENT</span><span>ACTIONS</span><span>STATUS</span></div>
      ${d.rows.map(x => `<a class="tr" href="#/incident/${enc(x.incident_id)}"><span class="mono">D${x.day}</span><span class="mono">#${x.risk.rank}</span><span class="mono">${esc(x.entity.type)} ${esc(x.entity.id)}</span><span class="mono num">${dec(x.risk.score, 1)}</span><span>${esc(x.kind === 'lanl_lateral_movement' ? 'Lateral movement chain' : x.kind === 'cert_insider_timeline' ? 'Insider timeline' : '—')}</span><span class="mono num">${x.confidence === null || x.confidence === undefined ? '—' : esc(x.confidence)}</span><span>${x.containment ? '<span class="pill act-pending">Proposed</span>' : '<span class="sub">Monitor only</span>'}</span><span>${x.pending ? `<span class="pill act-pending">${x.pending} waiting</span>` : x.proposed_impact ? `<span class="sub">${x.proposed_impact} to review</span>` : '<span class="sub">—</span>'}</span><span>${incPill(x.status)}${x.verdict ? ` <span class="sub">${esc(VERDICT[x.verdict.value] || x.verdict.value)}</span>` : ''}</span></a>`).join('') || `<div class="state">${soc.dataset === 'lanl' ? 'No incident has appeared yet at this replay time. Press ▶ Play or Jump to end.' : 'No incidents match.'}</div>`}</div>
      <div class="pager"><button class="btn sm" id="sPrev" ${soc.page ? '' : 'disabled'}>← Prev</button>Page ${soc.page + 1} / ${pages}<button class="btn sm" id="sNext" ${soc.page + 1 < pages ? '' : 'disabled'}>Next →</button></div></section>`;
  const go = () => { soc.page = 0; route(); };
  on('[data-ds]', 'click', e => { soc.dataset = e.currentTarget.dataset.ds; soc.day = ''; go(); });
  on('#sDay', 'keydown', e => { if (e.key === 'Enter') { const v = e.target.value.trim(); soc.day = /^\d{1,3}$/.test(v) ? v : ''; go(); } });
  on('#sSt', 'change', e => { soc.status = e.target.value; go(); });
  on('#sPrev', 'click', () => { soc.page--; route(); });
  on('#sNext', 'click', () => { soc.page++; route(); });
}

function chainHtml(pb) {
  const c = pb.chain, list = xs => xs.length ? xs.map(x => `<code>${esc(x)}</code>`).join(' ') : '<span class="sub">none</span>';
  return `<div class="facts"><div><span>Pivot host</span><b>${esc(c.pivot || 'none')}</b></div><div><span>Related accounts</span><b>${num(c.n_accounts)}</b></div><div><span>Hosts reached</span><b>${num(c.n_hosts)}</b></div><div><span>Confidence (vs train)</span><b>${esc(pb.confidence)} / threshold ${esc(pb.threshold)}</b></div></div>
    <div class="box"><span class="sub">Accounts logging on from the pivot for the first time</span><div class="wrap6">${list(c.accounts)}</div></div>
    <div class="box"><span class="sub">Hop 1: new destinations from the pivot</span><div class="wrap6">${list(c.hop1)}</div><span class="sub">Hop 2: new destinations from hop-1 hosts</span><div class="wrap6">${list(c.hop2)}</div></div>
    ${(pb.notes || []).length ? `<span class="sub">${esc(pb.notes.join(' · '))}</span>` : ''}`;
}
function timelineHtml(pb) {
  return `<div class="facts"><div><span>Phases with new steps</span><b>${esc(pb.confidence)} / 4 (threshold ${esc(pb.threshold)})</b></div><div><span>New phases</span><b>${esc((pb.new_phases || []).join(' → ') || 'none')}</b></div></div>
    <div class="tbl tl"><div class="tr head"><span>DAY</span><span>PHASE</span><span>STEP</span><span class="num">COUNT</span><span>NEW?</span></div>
    ${pb.timeline.map(s => `<div class="tr"><span class="mono">D${s.day}</span><span>${esc(s.phase)}</span><span class="mono">${esc(s.key)}</span><span class="mono num">${num(s.count)}</span><span>${s.new ? '<span class="pill act-pending">New vs 30 days</span>' : '<span class="sub">seen before</span>'}</span></div>`).join('') || '<div class="state">No steps in the 7-day window.</div>'}</div>`;
}
function actionButtons(inc, a) {
  if (a.status === 'proposed' && can('analyst')) return `<button class="btn sm primary" data-submit="${esc(a.action_id)}">${a.impact ? 'Send for approval' : 'Acknowledge'}</button>`;
  if (a.status === 'pending' && can('lead')) {
    const own = me.user === (a.submitted || {}).by || me.user === (a.proposed || {}).by;
    return own ? '<span class="sub">You proposed or sent this action: another lead must decide.</span>'
      : `<button class="btn sm primary" data-decide="approved" data-aid="${esc(a.action_id)}">Approve</button><button class="btn sm danger" data-decide="rejected" data-aid="${esc(a.action_id)}">Reject</button>`;
  }
  if (a.status === 'pending') return '<span class="sub">Waiting for a lead.</span>';
  return a.decision ? `<span class="sub">${esc(a.decision.value)} by <code>${esc(a.decision.by)}</code></span>` : '';
}
function actionsHtml(inc) {
  const acts = inc.actions || [];
  return `<div class="tbl acts"><div class="tr head"><span>ACTION</span><span>TARGET</span><span>ATT&amp;CK</span><span>D3FEND</span><span>IMPACT</span><span>STATUS</span><span>PROPOSED / SENT</span><span></span></div>
    ${acts.map(a => `<div class="tr"><span title="${esc(a.description)}">${esc(ACTION_TYPES[a.type] || a.type)}</span><span class="mono">${esc(a.target)}</span><code>${esc(a.attack)}</code><span title="${esc(a.d3fend_label)}"><code>${esc(a.d3fend)}</code> <span class="sub">${esc(a.d3fend_label)}</span></span><span>${a.impact ? '<b class="crit">yes</b>' : '<span class="sub">no</span>'}</span><span>${actPill(a.status)}</span><span>${who(a.proposed)} / ${who(a.submitted)}</span><span class="btns">${actionButtons(inc, a)}</span></div>`).join('') || '<div class="state">No actions.</div>'}</div>`;
}
async function renderSocIncident(tok, id) {
  const inc = await api('soc/incidents/' + enc(id));
  if (tok !== routeToken) return;
  const pb = inc.playbook || {}, c = inc.contributors || {}, ds = inc.event.dataset;
  const typeOpts = Object.entries(ACTION_TYPES).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('');
  view.innerHTML = `<div class="chips gap12"><a href="#/incidents">← Incidents</a><h1 class="fs20">${esc(inc.entity.type)} ${esc(inc.entity.id)}</h1>${incPill(inc.status)}<span class="sub">${esc(ds.toUpperCase())} · D${inc.day}</span></div>
    <div class="facts"><div><span>Rank of the day</span><b>#${inc.risk.rank}</b></div><div><span>Risk score</span><b>${dec(inc.risk.score, 2)}</b></div><div><span>ML score</span><b>${c.ml_score === null || c.ml_score === undefined ? '—' : dec(c.ml_score, 4)}</b></div><div><span>Rule alerts (deduplicated)</span><b>${num(c.rule_alerts)}</b></div><div><span>Verdict</span><b>${inc.verdict ? `${esc(VERDICT[inc.verdict.value] || inc.verdict.value)} · ${esc(inc.verdict.by)}` : '—'}</b></div></div>
    <div class="row"><div class="col flex-main">
      <section class="panel"><div class="panel-h"><h2>Why this entity is in the queue</h2></div><div class="panel-b stack8">
        <span>Rules: ${(c.rules || []).map(r => `<span class="rchip">${esc(r)}</span>`).join(' ') || '<span class="sub">none (ML score only)</span>'}</span>
        <span class="sub">${num((inc.alert_ids || []).length)} rule alerts in soc-alerts are linked to this incident.</span></div></section>
      <section class="panel"><div class="panel-h"><h2>Playbook: ${esc(pb.kind === 'cert_insider_timeline' ? 'insider timeline' : 'lateral movement chain')}</h2><span class="sub ml">Built from logs up to the incident day only. Nothing runs automatically.</span></div>
        <div class="panel-b stack10">${pb.kind === 'cert_insider_timeline' ? timelineHtml(pb) : pb.chain ? chainHtml(pb) : '<span class="sub">No playbook.</span>'}
          <ol class="steps">${(pb.steps || []).map(s => `<li>${esc(s)}</li>`).join('')}</ol></div></section>
      <section class="panel"><div class="panel-h"><h2>Response actions</h2><span class="sub ml">Actions with impact need a lead, who must differ from the person who proposed or sent them.</span></div>
        <div class="panel-b stack10">${actionsHtml(inc)}
          ${can('analyst') ? `<div class="editor"><span class="sub">Propose an action</span><select id="naType" aria-label="Action type">${typeOpts}</select><input id="naTarget" maxlength="128" placeholder="target (host or account)" aria-label="Target"><input id="naNote" maxlength="2000" placeholder="note" aria-label="Note"><button class="btn sm cta" id="naAdd">Add</button></div>` : ''}</div></section>
    </div><div class="col flex-side">
      <section class="panel"><div class="panel-h"><h2>MITRE ATT&amp;CK</h2></div><div class="panel-b wrap6">${(pb.attack || []).map(t => `<code class="accent">${esc(t)}</code>`).join(' ')}</div></section>
      <section class="panel"><div class="panel-h"><h2>Analyst verdict</h2></div><div class="panel-b stack8">
        ${can('analyst') ? `<select id="vdVal" aria-label="Verdict">${Object.entries(VERDICT).map(([k, v]) => `<option value="${k}" ${inc.verdict && inc.verdict.value === k ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select><textarea id="vdNote" rows="3" maxlength="2000" placeholder="note (saved to the audit log)"></textarea><button class="btn primary" id="vdSave">Save verdict</button>` : `<span class="sub">Your role (${esc(me.role)}) is read-only.</span>`}
        <span class="sub">The incident closes when it has a verdict and no action is waiting for a lead.</span></div></section>
    </div></div>`;
  const asof = socAsof(ds);
  const act = async (fn, okMsg) => { try { await fn(); toast(okMsg); route(); } catch (e) { toast(e.message, true); } };
  on('[data-submit]', 'click', e => act(() => postJson(`soc/incidents/${enc(id)}/actions/${enc(e.currentTarget.dataset.submit)}/submit`, { asof }), 'Saved'));
  on('[data-decide]', 'click', e => {
    const decision = e.currentTarget.dataset.decide, aid = e.currentTarget.dataset.aid;
    const note = prompt(decision === 'rejected' ? 'Reason for rejecting (required):' : 'Note (optional):') ?? null;
    if (note === null) return;
    act(() => postJson(`soc/approvals/${enc(id)}/${enc(aid)}`, { decision, note, asof }), decision === 'approved' ? 'Approved' : 'Rejected');
  });
  on('#naAdd', 'click', () => act(() => postJson(`soc/incidents/${enc(id)}/actions`, { type: byId('naType').value, target: byId('naTarget').value.trim(), note: byId('naNote').value, asof }), 'Action proposed'));
  on('#vdSave', 'click', () => act(() => postJson(`soc/incidents/${enc(id)}/verdict`, { value: byId('vdVal').value, note: byId('vdNote').value, asof }), 'Verdict saved'));
}

async function renderApprovals(tok) {
  const d = await api('soc/approvals');
  if (tok !== routeToken) return;
  view.innerHTML = `<div class="chips gap12"><h1>Approval queue</h1><span class="mono sub">${num(d.total)} actions waiting</span></div>
    <section class="panel ovh"><div class="tbl appr"><div class="tr head"><span>INCIDENT</span><span>ACTION</span><span>TARGET</span><span>D3FEND</span><span>SENT BY</span><span>NOTE</span><span></span></div>
    ${d.rows.map(({ incident: i, action: a }) => `<div class="tr"><a class="mono" href="#/incident/${enc(i.incident_id)}">${esc(i.dataset.toUpperCase())} D${i.day} ${esc(i.entity.id)}</a><span>${esc(ACTION_TYPES[a.type] || a.type)}</span><span class="mono">${esc(a.target)}</span><code>${esc(a.d3fend)}</code><code>${esc((a.submitted || {}).by)}</code><span title="${esc((a.submitted || {}).note || '')}">${esc((a.submitted || {}).note || '')}</span><span class="btns">${actionButtons(i, a)}</span></div>`).join('') || '<div class="state">Nothing is waiting for approval.</div>'}</div></section>`;
  on('[data-decide]', 'click', e => {
    const decision = e.currentTarget.dataset.decide, aid = e.currentTarget.dataset.aid;
    const row = d.rows.find(r => r.action.action_id === aid);
    const note = prompt(decision === 'rejected' ? 'Reason for rejecting (required):' : 'Note (optional):');
    if (note === null || !row) return;
    postJson(`soc/approvals/${enc(row.incident.incident_id)}/${enc(aid)}`, { decision, note, asof: socAsof(row.incident.dataset) })
      .then(r => { toast(r.ioc ? `Approved. Host ${r.ioc.indicator.value} is now an IOC.` : decision === 'approved' ? 'Approved' : 'Rejected'); route(); }, err => toast(err.message, true));
  });
}

async function renderIoc(tok) {
  const d = await api('soc/ioc');
  if (tok !== routeToken) return;
  view.innerHTML = `<div class="chips gap12"><h1>Indicators of compromise</h1><span class="mono sub">${num(d.total)} IOCs</span><span class="sub">Created when a lead approves “Block host traffic”. The IOC rule (platform/rules/ioc.py) alerts on every later logon from an active IOC host.</span></div>
    <section class="panel ovh"><div class="tbl iocs"><div class="tr head"><span>HOST</span><span>VALID FROM</span><span>PROPOSED BY</span><span>APPROVED BY</span><span>STATUS</span><span>INCIDENT</span><span></span></div>
    ${d.rows.map(x => `<div class="tr"><span class="mono">${esc(x.indicator.value)}</span><span class="mono">${esc(x.valid_from)}</span><code>${esc(x.proposed_by)}</code><code>${esc(x.approved_by)}</code><span>${x.active ? '<span class="pill act-approved">Active</span>' : '<span class="pill act-rejected">Revoked</span>'}</span><a class="mono" href="#/incident/${enc(x.incident_id)}">open</a><span class="btns">${x.active && can('lead') ? `<button class="btn sm danger" data-revoke="${esc(x.ioc_id)}">Revoke</button>` : ''}</span></div>`).join('') || '<div class="state">No IOC yet.</div>'}</div></section>`;
  on('[data-revoke]', 'click', e => {
    const note = prompt('Reason for revoking this IOC (required):');
    if (note === null) return;
    postJson(`soc/ioc/${enc(e.currentTarget.dataset.revoke)}/revoke`, { note }).then(() => { toast('IOC revoked'); route(); }, err => toast(err.message, true));
  });
}

async function renderAudit(tok) {
  const d = await api('soc/audit?limit=300');
  if (tok !== routeToken) return;
  if (!d.available) { view.innerHTML = '<div class="panel state">The audit log is turned off (AUDIT_STORE=off).</div>'; return; }
  view.innerHTML = `<div class="chips gap12"><h1>Audit log</h1><span class="mono sub">${num(d.total)} records</span>
      ${d.chain_ok ? '<span class="pill act-approved">Hash chain intact</span>' : `<span class="pill act-rejected">Hash chain broken: ${esc(d.problems.join('; '))}</span>`}<span class="sub">Append-only: the web account can only create records. Newest 300 shown.</span></div>
    <section class="panel ovh"><div class="tbl auditlog"><div class="tr head"><span>SEQ</span><span>TIME (UTC)</span><span>ACTOR</span><span>ROLE</span><span>ACTION</span><span>OUTCOME</span><span>TARGET</span><span>DETAIL</span></div>
    ${d.rows.map(r => `<div class="tr"><span class="mono">${r.seq}</span><span class="mono">${esc(String(r['@timestamp']).slice(0, 19))}</span><code>${esc(r.actor)}</code><span class="sub">${esc(r.role)}</span><span>${esc(r.action)}</span><span class="${r.outcome === 'failure' ? 'crit' : 'sub'}">${esc(r.outcome)}</span><span class="mono" title="${esc(r.target)}">${esc(r.target)}</span><span class="mono sub" title="${esc(JSON.stringify(r.detail))}">${esc(r.detail ? JSON.stringify(r.detail) : '')}</span></div>`).join('')}</div></section>`;
}

async function route() {
  const tok = ++routeToken;
  hideTip();
  const raw = location.hash.slice(1) || '/';
  const [path, qs] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  const name = parts[0] || 'dashboard';
  if (name === 'response') { location.replace(parts[1] ? `#/alert/${enc(parts[1])}` : '#/'); return; }
  const search = new URLSearchParams(qs || '');
  document.querySelectorAll('.side a').forEach(a => a.classList.toggle('on', a.dataset.nav === (name === 'alert' ? 'dashboard' : name === 'incident' ? 'incidents' : name)));
  // Chỉ áp tham số URL một lần, sau đó bỏ để thao tác trên trang không bị ghi đè khi vẽ lại
  if (qs) history.replaceState(null, '', '#' + path);
  if (!view.firstChild || view.dataset.route !== name + (parts[1] || '')) loading();
  view.dataset.route = name + (parts[1] || '');
  try {
    if (name === 'dashboard') await renderDashboard(tok);
    else if (name === 'alerts') { applyAlertParams(search); await renderAlerts(tok); }
    else if (name === 'alert' && parts[1]) await renderInvestigate(tok, parts[1]);
    else if (name === 'logs') { applyLogParams(search); await renderLogs(tok); }
    else if (name === 'cert') await renderCert(tok);
    else if (name === 'incidents') await renderSocIncidents(tok);
    else if (name === 'incident' && parts[1]) await renderSocIncident(tok, parts[1]);
    else if (name === 'approvals') await renderApprovals(tok);
    else if (name === 'ioc') await renderIoc(tok);
    else if (name === 'audit') await renderAudit(tok);
    else view.innerHTML = '<div class="panel state">Page not found.</div>';
  } catch (e) { if (tok === routeToken) showError(e); }
}
function renderLogin(msg) {
  stopClock();
  document.body.classList.add('signed-out');
  view.innerHTML = `<form class="panel login" id="loginForm">
    <div class="panel-h"><h2>Sign in</h2></div>
    <div class="u-display-flex u-flex-direction-column u-gap-12px panel-b">
      ${msg ? `<div class="box">${esc(msg)}</div>` : ''}
      <label class="u-display-flex u-flex-direction-column u-gap-6px"><span class="sub">Username</span><input id="lgUser" autocomplete="username" required maxlength="64"></label>
      <label class="u-display-flex u-flex-direction-column u-gap-6px"><span class="sub">Password</span><input id="lgPass" type="password" autocomplete="current-password" required maxlength="256"></label>
      <button class="btn big primary" type="submit">Sign in</button>
      <span class="sub">Roles: viewer (read only), analyst (decisions, Agent, proposes actions), lead (approves actions, manages IOCs, reads the audit log), admin (also re-runs the Agent).</span>
    </div></form>`;
  const form = document.getElementById('loginForm');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const b = form.querySelector('button');
    b.disabled = true;
    try {
      me = await api('login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: byId('lgUser').value, password: byId('lgPass').value }) });
      document.body.classList.remove('signed-out');
      start();
    } catch (err) { renderLogin(err.message); }
  });
  byId('lgUser').focus();
}
function drawMe() {
  const box = document.getElementById('me');
  box.innerHTML = me ? `<span class="sub"><b>${esc(me.user)}</b> · ${esc(me.role)}</span><button class="btn sm" id="logout">Sign out</button>` : '';
  document.querySelectorAll('.side [data-need]').forEach(a => { a.hidden = !can(a.dataset.need); }); // máy chủ vẫn kiểm tra quyền
  if (me) byId('logout').addEventListener('click', async () => {
    try { await postJson('logout', {}); } catch (_) { /* phiên đã hết hạn thì vẫn coi như đăng xuất */ }
    me = null; drawMe(); renderLogin('Signed out.');
  });
}
let started = false;
async function start() {
  drawMe();
  try {
    health = await api('health');
    document.getElementById('conn').className = 'conn ' + (health.es === 'red' ? 'bad' : 'ok');
    document.getElementById('connText').textContent = 'ES ' + health.es;
  } catch (e) {
    document.getElementById('conn').className = 'conn bad';
    document.getElementById('connText').textContent = 'ES disconnected';
  }
  if (!started) {
    started = true;
    initClock();
    document.getElementById('globalSearch').addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      const q = e.target.value.trim();
      if (q) location.hash = '#/alerts?q=' + enc(q);
    });
    window.addEventListener('hashchange', () => { if (me) route(); });
  }
  route();
}
async function boot() {
  try { me = await api('session'); } catch (_) { me = null; }
  if (me) start(); else renderLogin();
}
boot();
