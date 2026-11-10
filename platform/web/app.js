'use strict';
/* Web SOC/UEBA: SPA thuần, mọi dữ liệu lấy từ /api. Giá trị từ server luôn qua esc() trước khi ghép HTML. */

const view = document.getElementById('view');
const tip = document.getElementById('tip');
const SEV = { critical: ['Critical', '#f0524f', '#ff8f8b'], high: ['High', '#ff9f43', '#ffbb7a'], medium: ['Medium', '#f5d046', '#f5d046'], low: ['Low', '#3fa7f5', '#7cc3f8'] };
const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
const STATUS = { new: 'Mở', in_progress: 'Đang xử lý', approved: 'Đã duyệt', rejected: 'Từ chối' };
const HEAT = ['#15233a', '#17406a', '#1b6a9e', '#1f8fc2', '#22b8e0', '#ff9f43'];
const MIX_COLORS = { Kerberos: '#22b8e0', Network: '#22b8e0', NTLM: '#ff9f43', Interactive: '#ff9f43', Negotiate: '#8b7cf6', Service: '#8b7cf6', 'Không rõ / khác': '#5b6b85' };
const TACTICS = ['Lateral Movement', 'Credential Access', 'Initial Access', 'Defense Evasion', 'Persistence', 'Privilege Escalation'];

let health = { agent_ready: false, alert_days: [0, 0], analyst: 'analyst' };
let routeToken = 0;
const clock = { t: 0, start: 0, end: 0, playing: false, timer: null, speed: 1500 };
const CLOCK_KEY = 'soc-ueba-replay';

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const enc = encodeURIComponent;
const num = n => Number(n ?? 0).toLocaleString('vi-VN');
// Dấu thập phân là phẩy: dấu chấm đã dùng cho hàng nghìn (7.912), "1.000" sẽ bị đọc nhầm
const dec = (v, d) => Number(v ?? 0).toFixed(d).replace('.', ',');
const compact = n => (n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 1 : 2).replace(/\.?0+$/, '') + 'M' : n >= 1e3 ? (n / 1e3).toFixed(n >= 1e5 ? 0 : 1).replace(/\.0$/, '') + 'k' : String(n)).replace('.', ',');
const pad = n => String(n).padStart(2, '0');
const hhmm = t => `${pad(Math.floor(t % 86400 / 3600))}:${pad(Math.floor(t % 3600 / 60))}`;
const hhmmss = t => `${hhmm(t)}:${pad(t % 60)}`;
const when = t => `D${Math.floor(t / 86400)} ${hhmm(t)}`;
const zfmt = z => (z > 0 ? '+' : z < 0 ? '−' : '') + dec(Math.abs(z), 1);
const realTime = iso => { const d = new Date(iso); return isNaN(d) ? esc(iso) : d.toLocaleString('vi-VN'); };

async function api(path, opts) {
  const r = await fetch('/api/' + path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `Lỗi API (${r.status})`);
  return body;
}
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
const showError = e => { view.innerHTML = `<div class="panel state err">${esc(e.message)}<br><button class="btn" style="margin-top:12px" onclick="route()">Thử lại</button></div>`; };
const loading = () => { view.innerHTML = '<div class="panel state">Đang tải dữ liệu…</div>'; };
function showTip(ev, html) {
  tip.innerHTML = html; tip.hidden = false;
  const r = tip.getBoundingClientRect();
  tip.style.left = Math.min(ev.clientX + 12, innerWidth - r.width - 8) + 'px';
  tip.style.top = Math.max(ev.clientY - r.height - 10, 8) + 'px';
}
const hideTip = () => { tip.hidden = true; };

const sevBadge = s => `<span class="sev" style="color:${SEV[s][2]}"><i style="background:${SEV[s][1]}"></i>${SEV[s][0]}</span>`;
const pill = s => `<span class="pill st-${esc(s)}">${esc(STATUS[s] || s)}</span>`;
const logLink = (user, day, h) => `#/logs?${params({ user, day, h1: h, h2: h === undefined ? undefined : h + 1 })}`;
const chipHtml = (text, neg, i, act) => `<span class="chip${neg ? ' neg' : ''}">${esc(text)}<button data-${act}="${i}" aria-label="Bỏ filter">×</button></span>`;
function niceMax(v) {
  if (v <= 0) return 1;
  const m = 10 ** Math.floor(Math.log10(v));
  return [1, 1.5, 2, 3, 4, 5, 8, 10].map(x => x * m).find(x => x >= v);
}

/* ---------- Dashboard ---------- */
const dash = { tab: 0 };

function linePlot(rows, key, h, color, area, cls) {
  const max = niceMax(Math.max(...rows.map(r => r[key]), 1));
  const pts = rows.map((r, i) => `${i ? 'L' : 'M'}${(i / Math.max(rows.length - 1, 1) * 600).toFixed(1)} ${(h - r[key] / max * (h - 2)).toFixed(1)}`).join(' ');
  const ticks = [max, max * 2 / 3, max / 3, 0].map(v => `<span>${compact(Math.round(v))}</span>`).join('');
  return { max, html: `<div class="plot-row"><div class="yaxis" style="height:${h}px">${ticks}</div>
    <div class="chart ${cls}" style="height:${h}px;flex:1;min-width:0" data-plot>
      <svg viewBox="0 0 600 ${h}" preserveAspectRatio="none" aria-hidden="true">
        <path d="M0 0.5H600M0 ${h / 3}H600M0 ${2 * h / 3}H600" stroke="#1c2840" vector-effect="non-scaling-stroke"/>
        ${area ? `<path d="${pts} L600 ${h} L0 ${h} Z" fill="${color}" fill-opacity=".16"/>` : ''}
        <path d="${pts}" fill="none" stroke="${color}" stroke-width="2" vector-effect="non-scaling-stroke"/>
      </svg></div></div>` };
}
function timelineHtml(d) {
  const rows = d.logs.timeline;
  const main = linePlot(rows, 'n', 130, '#22b8e0', true, 'tl-main');
  const fail = linePlot(rows, 'fail', 56, '#ff9f43', false, 'tl-fail');
  const n = rows.length;
  const xt = n ? [0, .25, .5, .75, 1].map(f => `<span>${when(rows[Math.min(Math.round(f * (n - 1)), n - 1)].t)}</span>`).join('') : '';
  return `<div class="plot-title"><span class="swatch" style="background:#22b8e0"></span>Tất cả sự kiện</div>${main.html}
    <div class="plot-title" style="margin-top:8px"><span class="swatch" style="background:#ff9f43"></span>Đăng nhập thất bại</div>
    ${fail.html}<div class="xaxis" style="margin:6px 0 0 44px">${xt}</div>`;
}
function bindTimeline(d) {
  const rows = d.logs.timeline;
  on('[data-plot]', 'mousemove', e => {
    const box = e.currentTarget.getBoundingClientRect();
    const i = Math.max(0, Math.min(Math.round((e.clientX - box.left) / box.width * (rows.length - 1)), rows.length - 1));
    view.querySelectorAll('[data-plot]').forEach(p => {
      let c = p.querySelector('.cross');
      if (!c) { c = document.createElement('div'); c.className = 'cross'; p.append(c); }
      c.style.left = (i / Math.max(rows.length - 1, 1) * 100) + '%';
    });
    showTip(e, `<b>${when(rows[i].t)}</b><br>Sự kiện: ${num(rows[i].n)}<br>Thất bại: ${num(rows[i].fail)}`);
  });
  on('[data-plot]', 'mouseleave', () => { hideTip(); view.querySelectorAll('.cross').forEach(c => c.remove()); });
}
function heatHtml(d) {
  const by = new Map(d.logs.heat.map(b => [b.t, b.n]));
  const max = Math.max(1, ...d.logs.heat.map(b => b.n));
  let rows = '';
  for (let day = d.heat_days[0]; day <= d.heat_days[1]; day++) {
    let cells = '';
    for (let h = 0; h < 24; h++) {
      const n = by.get(day * 86400 + h * 3600) || 0;
      const lv = n ? Math.min(5, 1 + Math.floor(Math.sqrt(n / max) * 5)) : 0;
      cells += `<div style="background:${HEAT[lv]}" data-heat="D${day} ${pad(h)}h · ${num(n)} thất bại"></div>`;
    }
    rows += `<div class="r"><span>D${day}</span><div class="g">${cells}</div></div>`;
  }
  return `<div class="heat">${rows}<div class="xaxis" style="margin:4px 0 0 32px"><span>00h</span><span>12h</span><span>23h</span></div>
    <div class="scale">Ít${HEAT.map(c => `<i style="background:${c}"></i>`).join('')}Nhiều</div></div>`;
}
function mixHtml(title, data) {
  const total = Object.values(data).reduce((a, b) => a + b, 0) || 1;
  const parts = {};
  const OTHER = 'Không rõ / khác';
  for (const [k, v] of Object.entries(data)) { const n = MIX_COLORS[k] ? k : OTHER; parts[n] = (parts[n] || 0) + v; }
  const list = Object.entries(parts).sort((a, b) => (a[0] === OTHER) - (b[0] === OTHER) || b[1] - a[1]).map(([name, n]) => ({ name, n, pct: n / total * 100, color: MIX_COLORS[name] }));
  return `<div class="mix"><span class="ttl">${esc(title)}</span>
    <div class="bar">${list.map(p => `<div style="width:${p.pct}%;background:${p.color}" data-heat="${esc(p.name)} · ${num(p.n)} (${dec(p.pct, 1)}%)"></div>`).join('')}</div>
    <div class="names">${list.map(p => `<div><i style="background:${p.color}"></i>${esc(p.name)}<span>${p.pct < 1 ? dec(p.pct, 1) : Math.round(p.pct)}%</span></div>`).join('')}</div></div>`;
}
function ago(t, now) {
  const h = Math.round((now - t) / 3600);
  return h < 24 ? `${h} giờ trước` : `${Math.round(h / 24)} ngày trước`;
}
function queueRow(a, now) {
  const many = a.n > 1 ? `<span class="pill st-in_progress">${a.n} alert trong ngày</span>` : '';
  const start = a.day * 86400 + a.hour * 3600;
  return `<a class="todo" href="#/response/${a.id}">
    ${sevBadge(a.severity)}
    <div class="todo-b"><div class="todo-t"><b class="mono">${esc(a.user)}</b><span>${esc(a.title)}</span>${many}</div>
      <div class="todo-why">${esc(a.reason)}</div>
      ${a.agent_summary ? `<div class="todo-ai">AI: ${esc(a.agent_summary)}</div>` : ''}</div>
    <div class="todo-m"><span>${ago(start + 3600, now)}</span>${pill(a.status)}</div></a>`;
}
function trendHtml(rows) {
  const max = Math.max(1, ...rows.map(r => r.n));
  return `<div class="trend">${rows.map(r => `<div data-heat="${when(r.t)} · ${r.n} alert, ${r.critical} critical"><i style="height:${(r.n - r.critical) / max * 100}%;background:#3f5f8a"></i><i style="height:${r.critical / max * 100}%;background:#f0524f"></i></div>`).join('')}</div>
    <div class="xaxis"><span>48 giờ trước</span><span>cao nhất ${max} alert/giờ</span><span>hiện tại</span></div>
    <div class="scale" style="gap:12px"><span><i style="display:inline-block;background:#f0524f"></i> Critical</span><span><i style="display:inline-block;background:#3f5f8a"></i> Mức khác</span></div>`;
}
const CARDS = d => [
  ['CẦN XEM NGAY', num(d.high_groups), '#ff8f8b', 'Nhóm user-ngày có cặp máy mới dùng NTLM thành công'],
  ['ALERT MỚI 24 GIỜ QUA', num(d.last24), '#4cc9ec', 'Hành vi lệch khỏi thói quen vừa được phát hiện'],
  ['ĐANG CHỜ XỬ LÝ', num(d.open), '#e6ecf5', `Trên tổng ${num(d.total)} alert tới thời điểm này`],
  ['AGENT ĐÃ PHÂN TÍCH', num(d.analyzed), '#6fd3a5', 'Mở một alert ở màn Xử lý rồi bấm “Chạy Agent”'],
];
async function renderOverview(tok, tab) {
  const d = await api('overview?' + params({ asof: clock.t }));
  if (tok !== routeToken) return;
  document.getElementById('bellN').textContent = d.high_groups;
  document.getElementById('bellN').hidden = !d.high_groups;
  const maxU = Math.max(1, ...d.users.map(u => u.n));
  const maxT = Math.max(1, ...Object.values(d.tactics));
  if (tab === 1) return `<section class="panel"><div class="panel-h"><h2>Theo dõi</h2><span class="sub">${num(d.watch_total)} alert chưa có cặp máy mới dùng NTLM thành công, hiển thị tối đa 30</span><a class="ml" style="font-size:12px" href="#/alerts?status=new">Xem tất cả →</a></div>
      ${d.watch.map(a => queueRow(a, d.asof)).join('') || '<div class="state">Không có alert nào.</div>'}</section>`;
  return `
    <div class="kpis">${CARDS(d).map(k => `<div class="panel kpi"><span class="k">${k[0]}</span><div class="v"><b style="color:${k[2]}">${k[1]}</b></div><span class="d">${esc(k[3])}</span></div>`).join('')}</div>
    <div class="row">
      <section class="panel" style="flex:2 1 560px"><div class="panel-h"><h2>Cần xem ngay</h2><span class="sub">Gộp theo user và ngày, nhóm nặng và mới nhất ở trên</span><a class="ml" style="font-size:12px" href="#/alerts?priority=high&status=new">Xem tất cả →</a></div>
        ${d.queue.map(a => queueRow(a, d.asof)).join('') || '<div class="state">Chưa có alert cần xem ngay tới thời điểm này. Bấm ▶ Phát để chạy tiếp, hoặc xem tab Theo dõi.</div>'}</section>
      <div class="col" style="flex:1 1 320px">
        <section class="panel"><div class="panel-h"><h2>Alert theo giờ</h2></div><div class="panel-b">${trendHtml(d.trend)}</div></section>
        <section class="panel"><div class="panel-h"><h2>User có nhiều alert chưa xử lý</h2></div><div style="padding:4px 14px 10px">${d.users.map(u => `<div class="urow" style="grid-template-columns:minmax(0,1fr) 28px 70px"><a class="mono" href="#/alerts?user=${enc(u.name)}">${esc(u.name)}</a><span class="mono num">${u.n}</span><span class="meter"><span><i style="width:${u.n / maxU * 100}%;background:#ff9f43"></i></span></span></div>`).join('') || '<div class="state" style="padding:16px">Chưa có.</div>'}</div></section>
        <section class="panel"><div class="panel-h"><h2>Kiểu hành vi (MITRE)</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:9px">${Object.entries(d.tactics).map(([k, v]) => `<a class="tline" href="#/alerts?tactic=${enc(k)}"><span>${esc(k)}</span><i><u style="width:${v / maxT * 100}%"></u></i><b class="mono">${v}</b></a>`).join('') || '<span class="sub">Chưa có.</span>'}</div></section>
      </div>
    </div>`;
}
async function renderStats(tok) {
  const d = await api('auth-stats?' + params({ asof: clock.t }));
  if (tok !== routeToken) return;
  const l = d.logs, maxH = Math.max(1, ...Object.values(l.hosts));
  const facts = [['Sự kiện xác thực', compact(l.total)], ['Đăng nhập thất bại', compact(l.fail)], ['User hoạt động', num(l.users)]];
  return {
    html: `<div class="facts">${facts.map(f => `<div><span>${f[0]}</span><b>${f[1]}</b></div>`).join('')}<div><span>Khoảng dữ liệu</span><b>D${d.period[0]}–D${d.period[1]}</b></div></div>
    <section class="panel"><div class="panel-h"><h2>Sự kiện xác thực theo thời gian</h2><span class="sub">mỗi ${d.interval / 3600} giờ, 7 ngày gần nhất</span></div><div class="panel-b">${timelineHtml(d)}</div></section>
    <div class="row fill">
      <section class="panel grow2"><div class="panel-h"><h2>Đăng nhập thất bại · ngày × giờ</h2></div><div class="panel-b">${heatHtml(d)}</div></section>
      <div class="col grow1">
        <section class="panel"><div class="panel-h"><h2>Kiểu xác thực</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:14px">${mixHtml('AUTH TYPE', l.auth)}${mixHtml('LOGON TYPE', l.logon)}</div></section>
        <section class="panel"><div class="panel-h"><h2>Máy đích nhận nhiều xác thực</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:9px">${Object.entries(l.hosts).map(([k, v]) => `<div class="hrow"><a class="mono" href="#/logs?${params({ dst_comp: k })}">${esc(k)}</a><div class="t"><i style="width:${v / maxH * 100}%"></i></div><span class="mono num" style="color:var(--text-2)">${compact(v)}</span></div>`).join('')}</div></section>
      </div>
    </div>`, d };
}
async function renderDashboard(tok) {
  const tabs = `<div class="tabs">${['Cần xem ngay', 'Theo dõi', 'Thống kê xác thực'].map((t, i) => `<button data-tab="${i}" class="${i === dash.tab ? 'on' : ''}" aria-pressed="${i === dash.tab}">${t}</button>`).join('')}</div>`;
  let body, stats = null;
  if (dash.tab < 2) body = await renderOverview(tok, dash.tab);
  else { stats = await renderStats(tok); body = stats && stats.html; }
  if (tok !== routeToken || body === undefined) return;
  view.innerHTML = tabs + body;
  on('[data-tab]', 'click', e => { dash.tab = +e.currentTarget.dataset.tab; route(); });
  on('[data-heat]', 'mousemove', e => showTip(e, esc(e.currentTarget.dataset.heat)));
  on('[data-heat]', 'mouseleave', hideTip);
  if (stats) bindTimeline(stats.d);
}

/* ---------- Danh sách alert ---------- */
const PRIORITY = { high: 'Cần xem ngay', medium: 'Theo dõi', low: 'Ít dấu hiệu' };
const FACETS = [['severity', 'SEVERITY'], ['priority', 'MỨC ƯU TIÊN'], ['status', 'TRẠNG THÁI'], ['tactic', 'MITRE TACTIC'], ['rule', 'RULE KHỚP']];
const emptySel = () => ({ severity: [], priority: [], status: [], tactic: [], rule: [], user: [] });
const al = { sel: { ...emptySel(), status: ['new', 'in_progress'] }, q: '', page: 0, sort: 'time', picked: new Set(), open: { severity: true, status: true } };
const SAVE_KEY = 'soc-ueba-alert-filter';
try { const s = JSON.parse(localStorage.getItem(SAVE_KEY)); if (s) { al.sel = { ...emptySel(), ...s.sel }; al.q = s.q || ''; } } catch (_) { /* không có bộ lọc đã lưu */ }

const alertFilters = () => Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => `${k}:${v}`));
const facetLabel = (k, v) => k === 'priority' ? (PRIORITY[v] || v) : k === 'severity' ? (SEV[v] ? SEV[v][0] : v) : k === 'status' ? (STATUS[v] || v) : k === 'rule' ? (v === '(none)' ? 'Không khớp rule' : v.replace('sigma_', '')) : v;
function facetValues(k, counts) {
  const fixed = k === 'priority' ? Object.keys(PRIORITY) : k === 'severity' ? SEV_ORDER : k === 'status' ? Object.keys(STATUS) : Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
  return [...new Set([...fixed, ...al.sel[k]])];
}
function alertRow(a) {
  const on_ = al.picked.has(a.id);
  return `<div class="tr${on_ ? ' sel' : ''}">
    <input type="checkbox" class="rd" data-pick="${a.id}" ${on_ ? 'checked' : ''} aria-label="Chọn ${esc(a.short)}">
    <span class="mono" style="color:var(--muted);font-size:12px">D${a.day} ${pad(a.hour)}:00</span>
    <span><a class="mono" style="font-size:12px" href="#/alert/${a.id}">${esc(a.short)}</a></span>${sevBadge(a.severity)}
    <span class="mono" style="font-size:12px">${esc(a.user)}</span>
    <span class="mono" style="font-size:12px;color:var(--text-2)">${esc(a.src)} → ${esc(a.dst)}</span>
    <span title="${esc(a.desc)}">${esc(a.desc)}</span>
    <code style="color:var(--accent-2);font-size:11px">${esc(a.mitre.technique_id)}</code>
    <span class="mono num" style="font-size:12px">${dec(a.score, 3)}</span>${pill(a.status)}</div>`;
}
async function renderAlerts(tok) {
  const qs = params({ q: al.q, f: alertFilters(), page: al.page, sort: al.sort, asof: clock.t });
  const d = await api('alerts?' + qs);
  if (tok !== routeToken) return;
  const chips = Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => ({ k, v })));
  const pages = Math.max(1, Math.ceil(d.total / d.size));
  view.innerHTML = `
    <div class="chips" style="gap:10px"><h1>Alert</h1><span class="mono sub" style="font-size:12px">${num(d.total)} khớp</span>
      <div class="ml" style="display:flex;gap:8px"><button class="btn" id="saveF">Lưu bộ lọc</button><a class="btn" href="/api/alerts.csv?${params({ q: al.q, f: alertFilters(), asof: clock.t })}">Xuất CSV</a></div></div>
    <div class="bar-filters"><label class="q"><span>QUERY</span><input id="aq" value="${esc(al.q)}" placeholder="user, máy, alert ID, rule… rồi Enter" aria-label="Truy vấn alert"></label>
      ${chips.map((c, i) => chipHtml(`${c.k}: ${facetLabel(c.k, c.v)}`, false, i, 'rmc')).join('')}
      ${chips.length || al.q ? '<button class="btn link" id="clearF">Xóa tất cả</button>' : ''}</div>
    <div class="row"><aside class="panel facets" aria-label="Bộ lọc">${FACETS.map(([k, title]) => `<div class="facet">
      <button data-open="${k}" aria-expanded="${!!al.open[k]}"><span>${title}</span>${al.sel[k].length ? `<span class="badge">${al.sel[k].length}</span>` : ''}<svg class="ml" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="transform:rotate(${al.open[k] ? 180 : 0}deg)" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
      ${al.open[k] ? `<div class="items" role="group" aria-label="${title}">${facetValues(k, d.facets[k]).map(v => `<label><input type="checkbox" class="rd" data-facet="${k}" value="${esc(v)}" ${al.sel[k].includes(v) ? 'checked' : ''}>${k === 'severity' && SEV[v] ? `<i style="background:${SEV[v][1]}"></i>` : ''}<span class="txt" title="${esc(v)}">${esc(facetLabel(k, v))}</span><span class="n">${num(d.facets[k][v] || 0)}</span></label>`).join('')}</div>` : ''}
    </div>`).join('')}</aside>
    <section class="panel alerts" style="flex:4 1 600px;overflow:hidden">
      <div class="toolbar"><span>${al.picked.size} đã chọn</span>
        <select id="bulkS" aria-label="Trạng thái mới">${Object.entries(STATUS).map(([k, v]) => `<option value="${k}">${v}</option>`).join('')}</select>
        <button class="btn sm" id="bulkGo" ${al.picked.size ? '' : 'disabled'}>Đổi trạng thái</button>
        ${al.picked.size === 1 ? `<a class="btn sm primary" href="#/response/${[...al.picked][0]}">Xử lý</a>` : ''}
        <label class="ml">Sắp xếp: <select id="sortS"><option value="time" ${al.sort === 'time' ? 'selected' : ''}>thời gian ↓</option><option value="score" ${al.sort === 'score' ? 'selected' : ''}>điểm ↓</option></select></label></div>
      <div class="tbl"><div class="tr head"><span></span><span>THỜI GIAN</span><span>ID</span><span>SEVERITY</span><span>USER</span><span>NGUỒN → ĐÍCH</span><span>MÔ TẢ</span><span>MITRE</span><span class="num">ĐIỂM</span><span>TRẠNG THÁI</span></div>
      ${d.rows.map(alertRow).join('') || '<div class="state">Không có alert nào khớp bộ lọc.</div>'}</div>
      <div class="pager"><button class="btn sm" id="pPrev" ${al.page ? '' : 'disabled'}>← Trước</button>Trang ${al.page + 1} / ${pages}<button class="btn sm" id="pNext" ${al.page + 1 < pages ? '' : 'disabled'}>Sau →</button></div>
    </section></div>`;
  const go = () => { al.page = 0; route(); };
  on('#aq', 'keydown', e => { if (e.key === 'Enter') { al.q = e.target.value.trim(); go(); } });
  on('[data-open]', 'click', e => { const k = e.currentTarget.dataset.open; al.open[k] = !al.open[k]; route(); });
  on('[data-facet]', 'change', e => { const k = e.target.dataset.facet, v = e.target.value; al.sel[k] = e.target.checked ? [...al.sel[k], v] : al.sel[k].filter(x => x !== v); go(); });
  on('[data-rmc]', 'click', e => { const c = chips[+e.currentTarget.dataset.rmc]; al.sel[c.k] = al.sel[c.k].filter(x => x !== c.v); go(); });
  on('#clearF', 'click', () => { al.sel = emptySel(); al.q = ''; go(); });
  on('[data-pick]', 'change', e => { e.target.checked ? al.picked.add(e.target.dataset.pick) : al.picked.delete(e.target.dataset.pick); route(); });
  on('#sortS', 'change', e => { al.sort = e.target.value; go(); });
  on('#pPrev', 'click', () => { al.page--; route(); });
  on('#pNext', 'click', () => { al.page++; route(); });
  on('#saveF', 'click', () => { try { localStorage.setItem(SAVE_KEY, JSON.stringify({ sel: al.sel, q: al.q })); toast('Đã lưu bộ lọc trên trình duyệt này'); } catch (_) { toast('Trình duyệt không cho lưu bộ lọc', true); } });
  on('#bulkGo', 'click', async () => {
    const status = document.getElementById('bulkS').value;
    try { const r = await setStatus([...al.picked], status, ''); toast(`Đã đổi ${r.changed} alert sang "${STATUS[status]}"`); al.picked.clear(); route(); } catch (e) { toast(e.message, true); }
  });
}
const setStatus = (ids, status, note) => api('alerts/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids, status, note }) });

/* ---------- Chi tiết alert ---------- */
const PRIORITY_CLS = { high: 'badge-critical', medium: 'badge-medium', low: 'badge-low' };
function evidenceHtml(ev, a) {
  if (!ev) return '';
  const link = (field, value) => `#/logs?${params({ [field]: value, ...(field === 'user' ? {} : { user: a.user }), day: a.day, h1: a.hour, h2: a.hour + 1 })}`;
  const rows = ev.edges.map(e => `<div class="tr"><span>${esc(e.src)} → ${esc(e.dst)}</span><span>${esc(e.clock)}</span><span class="num">${num(e.n)}</span><span>${esc(e.auth.join(', '))}</span><span style="white-space:normal;font-family:inherit;color:${e.is_new || e.ntlm_success ? 'var(--high-fg)' : 'var(--muted)'}">${esc(e.flags.join(' · ') || 'Cặp máy quen')}</span></div>`).join('');
  return `<section class="panel"><div class="panel-h"><h2>Bằng chứng và IOC</h2><span class="badge-sev ${PRIORITY_CLS[ev.priority]}">${esc(ev.priority_label)}</span><span class="sub ml">Rút từ log trong giờ alert</span></div>
    <div class="panel-b" style="display:flex;flex-direction:column;gap:10px">
      <span>${esc(ev.basis)}. Tổng ${num(ev.total_edges)} cặp máy, ${num(ev.new_edges)} cặp mới.${ev.truncated ? ' Chỉ xét 10.000 sự kiện đầu.' : ''}</span>
      ${ev.iocs.length ? `<div><span class="sub">IOC ứng viên, cần analyst xác minh</span><div class="chips" style="margin-top:6px">${ev.iocs.map(i => `<a class="rchip" title="${esc(i.why)}" href="${link(i.field, i.value)}">${esc(i.type)}: ${esc(i.value)}</a>`).join('')}</div></div>` : ''}
      ${rows ? `<div class="tbl evd"><div class="tr head"><span>CẶP MÁY</span><span>LẦN ĐẦU</span><span class="num">SỐ LẦN</span><span>KIỂU</span><span>DẤU HIỆU</span></div>${rows}</div>` : '<span class="sub">Không có đăng nhập giữa hai máy khác nhau trong giờ này.</span>'}
      ${ev.identity_changes.length ? `<div class="sub">Dùng danh tính khác: ${ev.identity_changes.map(x => `${esc(x.dst_user)} (${esc(x.src)} → ${esc(x.dst)}, ${x.n} lần)`).join('; ')}</div>` : ''}
    </div></section>`;
}
function agentPanel(x) {
  if (!x) return `<div class="box"><span class="sub">Chưa có phân tích.</span><span class="prose">${health.agent_ready ? 'Bấm “Chạy Agent” ở màn Xử lý để phân tích alert này.' : 'AI Agent chưa được tích hợp nên alert này chưa có nhận định AI.'}</span></div>`;
  const conf = Number(x.confidence);
  return `<div class="box" style="flex-direction:row;align-items:center;gap:10px"><span class="sub">Nhận định</span><b style="color:#f7bd75">${esc(x.summary)}</b>${isNaN(conf) ? '' : `<span class="mono ml" style="font-size:12px">độ tin cậy ${dec(conf, 2)}</span>`}</div>
    <p class="prose">${esc(x.explanation)}</p>${x.recommended_action ? `<div><span class="sub">Đề xuất</span><p class="prose">${esc(x.recommended_action)}</p></div>` : ''}`;
}
const fv = v => typeof v === 'number' ? (Number.isInteger(v) ? num(v) : v.toLocaleString('vi-VN', { maximumFractionDigits: 3 })) : '—';
async function renderDetail(tok, id) {
  const d = await api('alerts/' + enc(id));
  if (tok !== routeToken) return;
  const a = d.alert, f = d.features;
  const scores = [['ECOD', f.score_ecod, 'trọng số 50%'], ['Isolation Forest', f.score_if, 'trọng số 50%'], ['Baseline thống kê', f.score_stat, 'tham khảo'], ['Autoencoder', f.score_ae, 'tham khảo'], ['Rule', f.score_rule, 'tham khảo']];
  const maxN = Math.max(1, ...d.history.map(x => x.n));
  const zc = z => Math.abs(z) >= 10 ? 'var(--critical-fg)' : Math.abs(z) >= 3 ? 'var(--high-fg)' : 'var(--text-2)';
  view.innerHTML = `
    <div class="chips" style="gap:12px"><h1 style="font-size:20px">${esc(a.title)}</h1><span class="badge-sev badge-${a.severity}">${a.severity.toUpperCase()}</span>${pill(a.status)}
      <div class="ml" style="display:flex;gap:8px"><a class="btn" href="${logLink(a.user, a.day, a.hour)}">Tra log user</a><a class="btn" href="#/logs?tab=trace&alert=${a.id}">Trace phiên</a><a class="btn cta" href="#/response/${a.id}">Xử lý</a></div></div>
    <div class="facts"><div><span>Alert ID</span><b title="${esc(a.id)}">${esc(a.short)}</b></div><div><span>User</span><b>${esc(a.user)}</b></div><div><span>Cửa sổ</span><b>D${a.day} ${pad(a.hour)}:00–${pad(a.hour + 1)}:00</b></div><div><span>Máy nguồn → đích chính</span><b>${esc(a.src)} → ${esc(a.dst)}</b></div><div><span>Điểm gộp</span><b style="color:var(--critical-fg)">${dec(a.score, 4)}</b></div></div>
    <div class="row"><div class="col" style="flex:3 1 560px">
      ${evidenceHtml(d.evidence, a)}
      <section class="panel"><div class="panel-h"><h2>Điểm theo thành phần</h2><span class="sub ml">chuẩn hoá ECDF trên train</span></div><div class="panel-b">
        ${scores.map(s => `<div class="score"><span>${s[0]} <span class="sub">· ${s[2]}</span></span><div class="t"><i style="width:${(s[1] || 0) * 100}%"></i></div><b>${dec(s[1], 3)}</b></div>`).join('')}
        ${d.is_human_prob != null ? `<div class="score"><span>Giống máy <span class="sub">· không vào điểm</span></span><div class="t"><i style="width:${(1 - d.is_human_prob) * 100}%;background:#5b6b85"></i></div><b>${dec(1 - d.is_human_prob, 3)}</b></div>` : ''}</div></section>
      <section class="panel"><div class="panel-h"><h2>Feature so với baseline</h2><span class="sub ml">${d.baseline_source === 'peer' ? 'user chưa đủ lịch sử, dùng nhóm tương đồng' : 'z tính trên thang log với feature đếm, như trong model'}</span></div><div class="panel-b">
        ${d.table.length ? `<div class="tbl ft"><div class="tr head"><span>FEATURE</span><span class="num">GIÁ TRỊ</span><span class="num">BASELINE USER</span><span class="num">NHÓM</span><span class="num">Z-SCORE</span></div>
        ${d.table.map(r => `<div class="tr"><span>${esc(r.name)}</span><span class="num" style="font-weight:600">${fv(r.value)}</span><span class="num" style="color:var(--muted)">${fv(r.user)}</span><span class="num" style="color:var(--muted)">${fv(r.peer)}</span><span class="num" style="color:${zc(r.z)}">${zfmt(r.z)}</span></div>`).join('')}</div>` : '<div class="state">Chưa có baseline. Chạy ml/src/export_baseline.py rồi khởi động lại API.</div>'}</div></section>
      <section class="panel"><div class="panel-h"><h2>Lịch sử đăng nhập của ${esc(a.user)}</h2><span class="sub ml">sự kiện / ngày</span></div><div class="panel-b">
        <div class="bars">${d.history.map(x => `<div><span>${compact(x.n)}</span><i class="${x.day === a.day ? 'hit' : ''}" style="height:${Math.max(2, Math.round(Math.sqrt(x.n / maxN) * 120))}px"></i></div>`).join('')}</div>
        <div class="bar-x" style="margin:4px 0 12px">${d.history.map(x => `<span>D${x.day}</span>`).join('')}</div>
        <div class="sub" style="margin-bottom:4px">${num(d.events_total)} sự kiện trong cửa sổ alert, hiển thị 8 sự kiện cuối</div>
        <div class="tbl ev"><div class="tr head"><span>THỜI GIAN</span><span>SRC</span><span>DST</span><span>AUTH</span><span>LOGON</span><span>ORIENT.</span><span>KẾT QUẢ</span></div>
        ${d.events.map(e => `<div class="tr"><span style="color:var(--muted)">${hhmmss(e.time)}</span><span>${esc(e.src_comp)}</span><span>${esc(e.dst_comp)}</span><span>${esc(e.auth_type)}</span><span>${esc(e.logon_type)}</span><span>${esc(e.auth_orient)}</span><span style="color:${e.success ? 'var(--text-2)' : 'var(--critical-fg)'}">${e.success ? 'Success' : 'Fail'}</span></div>`).join('')}</div></div></section>
    </div><div class="col" style="flex:2 1 340px">
      <section class="panel" style="border-color:#2c3d5c"><div class="panel-h"><h2>Phân tích AI</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:12px">${agentPanel(d.agent_analysis)}</div></section>
      <section class="panel"><div class="panel-h"><h2>MITRE ATT&amp;CK</h2></div><div class="panel-b"><div class="box"><div><code style="color:var(--accent-2)">${esc(a.mitre.technique_id)}</code> <b>${esc(a.mitre.technique_name)}</b></div><span class="sub">${esc(a.mitre.tactic)}</span><span style="font-size:12px;color:var(--text-2)">Feature nổi bật: ${esc(f.top_feature)} (z ${dec(f.top_z, 1)})</span></div></div></section>
      <section class="panel"><div class="panel-h"><h2>Rule chính đã khớp</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:8px">
        ${d.rule ? `<span><span class="rchip">${esc(d.rule.id)}</span></span><span class="prose">${esc(d.rule.description)}</span><span class="sub">Có thể báo nhầm: ${esc(d.rule.falsepositives.join('; '))}</span>` : '<span class="sub">Alert này chỉ do model phát hiện, không khớp rule nào.</span>'}</div></section>
    </div></div>`;
}

/* ---------- Xử lý ---------- */
const AUDIT_NOTE = a => a.action === 'agent' ? `Phân tích xong: ${a.note}` : `${STATUS[a.from] || a.from} → ${STATUS[a.to] || a.to}${a.note ? ` · "${a.note}"` : ''}`;
const stepsHtml = run => !run ? '' : `<ol style="margin:0;padding:0;list-style:none">${run.steps.map(s => `<li class="hop" style="grid-template-columns:minmax(0,1fr) 70px"><div style="display:flex;flex-direction:column;gap:3px;min-width:0"><span style="font-weight:500">${esc(s.title)}</span><span class="mono sub" style="overflow-wrap:anywhere">${esc(s.detail)}</span></div><span class="mono sub num">${num(s.ms)} ms</span></li>`).join('')}</ol>
  <span class="sub">${esc(run.model)} · ${run.rounds} vòng · ${num(run.tokens.input + run.tokens.output)} token · ${realTime(run.ts)}</span>`;
async function renderResponse(tok, id) {
  const q = await api('alerts?' + params({ f: ['status:new', 'status:in_progress', 'priority:high'], sort: 'score', size: 50, asof: clock.t }));
  if (tok !== routeToken) return;
  const current = id || (q.rows[0] && q.rows[0].id);
  if (!current) { view.innerHTML = '<div class="panel state">Không còn alert “Cần xem ngay” chờ xử lý tới thời điểm này. Các alert khác nằm ở tab Theo dõi trên Dashboard.</div>'; return; }
  const d = await api('alerts/' + enc(current));
  if (tok !== routeToken) return;
  const a = d.alert, decided = a.status === 'approved' || a.status === 'rejected';
  const decide = async (status, note) => { try { await setStatus([a.id], status, note); toast(`Đã ghi: ${STATUS[status]}`); route(); } catch (e) { toast(e.message, true); } };
  view.innerHTML = `<div class="row">
    <section class="panel queue" aria-label="Hàng đợi"><div class="panel-h"><h2>Cần xem ngay</h2><span class="sub ml">${num(q.total)} alert</span></div>
      <div class="queue-list">${q.rows.map(x => `<a class="q-item ${x.id === current ? 'on' : ''}" href="#/response/${x.id}"><div style="display:flex;align-items:center;gap:8px"><code style="color:var(--accent-2);font-size:12px">${esc(x.short)}</code><span class="badge-sev badge-${x.severity}" style="padding:1px 6px;font-size:11px">${SEV[x.severity][0]}</span><span class="sub ml">${x.has_agent ? 'Agent xong' : 'Chưa chạy'}</span></div><span>${esc(x.title)}</span><span class="mono sub" style="font-size:12px">${esc(x.user)} · D${x.day} ${pad(x.hour)}:00</span></a>`).join('')}</div>
      ${q.total > q.rows.length ? `<div class="pager">Hiển thị ${q.rows.length} alert điểm cao nhất</div>` : ''}</section>
    <div class="col" style="flex:3 1 560px">
      <div class="chips" style="gap:12px"><h1 style="font-size:20px">${esc(a.short)} · ${esc(a.user)}</h1><span class="badge-sev badge-${a.severity}">${a.severity.toUpperCase()}</span>${pill(a.status)}<a class="ml" href="#/alert/${a.id}">Xem chi tiết alert →</a></div>
      ${evidenceHtml(d.evidence, a)}
      <section class="panel"><div class="panel-h"><h2>Agent điều tra</h2><button class="btn primary ml" id="runAgent" ${health.agent_ready ? '' : 'disabled title="AI Agent chưa được cấu hình"'}>${d.agent_analysis ? 'Chạy lại' : 'Chạy Agent'}</button></div><div class="panel-b" style="display:flex;flex-direction:column;gap:12px">${stepsHtml(d.agent_run)}${agentPanel(d.agent_analysis)}${d.agent_analysis?.requires_approval ? '<span class="sub">Đề xuất này cần analyst duyệt trước khi thực hiện.</span>' : ''}</div></section>
      <section class="panel"><div class="panel-h"><h2>Quyết định của analyst</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:10px">
        ${decided ? `<div class="box" style="flex-direction:row;align-items:center;flex-wrap:wrap;gap:12px"><b>${STATUS[a.status]}</b><span>bởi <code>${esc(d.reviewed_by)}</code> lúc ${realTime(d.reviewed_at)}</span><button class="btn ml" id="undo">Hoàn tác</button></div>` : `
        ${d.agent_analysis ? '' : '<span class="sub">Chưa có kết luận của Agent, quyết định này hoàn toàn của analyst.</span>'}
        <label style="display:flex;flex-direction:column;gap:6px"><span class="sub">Ghi chú (lưu vào nhật ký)</span><textarea id="note" rows="3" maxlength="2000"></textarea></label>
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center"><button class="btn big primary" data-st="approved">Duyệt</button><button class="btn big danger" data-st="rejected">Từ chối</button>${a.status === 'new' ? '<button class="btn big" data-st="in_progress">Nhận xử lý</button>' : ''}<span class="sub">Người duyệt: <code>${esc(health.analyst)}</code></span></div>`}</div></section>
      <section class="panel"><div class="panel-h"><h2>Nhật ký xử lý</h2></div><div class="panel-b"><div class="tbl audit"><div class="tr head"><span>THỜI GIAN</span><span>NGƯỜI / HỆ THỐNG</span><span>HÀNH ĐỘNG</span></div>
        <div class="tr"><span class="mono" style="color:var(--muted)">D${a.day} ${pad(a.hour)}:00</span><code>system</code><span>Tạo alert, điểm gộp ${dec(a.score, 4)} (${a.severity})</span></div>
        ${d.audit.map(x => `<div class="tr"><span class="mono" style="color:var(--muted)">${realTime(x.ts)}</span><code>${esc(x.actor)}</code><span>${esc(AUDIT_NOTE(x))}</span></div>`).join('')}</div></div></section>
    </div></div>`;
  on('#runAgent', 'click', async e => {
    const force = !!d.agent_analysis;
    if (force && !confirm('Chạy lại Agent sẽ tính phí API lần nữa. Tiếp tục?')) return;
    const b = e.currentTarget;
    b.disabled = true; b.textContent = 'Đang phân tích…';
    try {
      await api(`alerts/${enc(a.id)}/agent`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ force }) });
      toast('Agent đã phân tích xong'); route();
    } catch (err) { toast(err.message, true); b.disabled = false; b.textContent = force ? 'Chạy lại' : 'Chạy Agent'; }
  });
  on('[data-st]', 'click', e => decide(e.currentTarget.dataset.st, document.getElementById('note').value));
  on('#undo', 'click', () => decide('new', 'Hoàn tác quyết định'));
}

/* ---------- Tra log + Trace ---------- */
const lg = { q: '', filters: [], day: null, h1: 0, h2: 24, page: 0, tab: 0, open: -1, editing: null, edVals: [], edOp: 'is', traceAlert: null };
const LOG_FIELD_NAMES = ['user', 'dst_user', 'src_comp', 'dst_comp', 'auth_type', 'logon_type', 'auth_orient', 'success', 'redteam'];
const logQuery = () => ({ q: lg.q, f: lg.filters.filter(x => !x.neg).map(x => `${x.f}:${x.v}`), nf: lg.filters.filter(x => x.neg).map(x => `${x.f}:${x.v}`), day: lg.day, h1: lg.day === null ? undefined : lg.h1, h2: lg.day === null ? undefined : lg.h2, asof: clock.t });
function timeControls() {
  const hours = (sel, from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i).map(h => `<option value="${h}" ${h === sel ? 'selected' : ''}>${pad(h)}:00</option>`).join('');
  return `<select id="lDay" aria-label="Ngày"><option value="">Mọi ngày</option>${Array.from({ length: 30 }, (_, d) => `<option value="${d}" ${d === lg.day ? 'selected' : ''}>D${d}</option>`).join('')}</select>
    ${lg.day === null ? '' : `<select id="lH1" aria-label="Từ giờ">${hours(lg.h1, 0, 23)}</select><select id="lH2" aria-label="Đến giờ">${hours(lg.h2, 1, 24)}</select>`}`;
}
function docsHtml(d) {
  const max = Math.max(1, ...d.histogram.map(b => b.n));
  const peak = d.histogram.reduce((a, b) => b.n > a ? b.n : a, 0);
  const n = d.histogram.length, step = n > 1 ? [0, .25, .5, .75, 1] : [0];
  const lbl = d.step >= 86400 ? t => 'D' + Math.floor(t / 86400) : hhmm;
  const pages = Math.max(1, Math.min(200, Math.ceil(d.total / d.size)));
  return `<section class="panel panel-b" style="display:flex;flex-direction:column;gap:8px"><div><span class="big-n">${num(d.total)}</span> <span class="sub" style="font-size:12px">bản ghi · ${d.step >= 86400 ? '1 ngày' : d.step >= 3600 ? '1 giờ' : d.step / 60 + ' phút'} / cột</span></div>
      <div class="histo">${d.histogram.map(b => `<div class="${b.n === peak && peak ? 'peak' : ''}" style="height:${b.n ? Math.max(2, b.n / max * 100) : 0}%" data-heat="${when(b.t)} · ${num(b.n)}"></div>`).join('')}</div>
      <div class="xaxis">${n ? step.map(f => `<span>${lbl(d.histogram[Math.round(f * (n - 1))].t)}</span>`).join('') : ''}</div></section>
    <section class="panel" style="overflow:hidden"><div class="tbl logs-t"><div class="tr head"><span></span><span>THỜI GIAN</span><span>SRC_USER</span><span>DST_USER</span><span>SRC</span><span>DST</span><span>AUTH</span><span>LOGON</span><span>ORIENT.</span><span>RESULT</span></div>
      ${d.rows.map((r, i) => `<div style="border-bottom:1px solid var(--line-soft)"><div class="tr" style="border:0"><button class="expand" data-doc="${i}" aria-expanded="${lg.open === i}" aria-label="Mở rộng bản ghi">${lg.open === i ? '▾' : '▸'}</button>
        <span style="color:var(--muted)">D${r.day} ${hhmmss(r.time)}</span><span title="${esc(r.user)}">${esc(r.user)}</span><span title="${esc(r.dst_user)}" style="color:${r.user !== r.dst_user ? 'var(--high-fg)' : 'inherit'}">${esc(r.dst_user)}</span><span>${esc(r.src_comp)}</span><span>${esc(r.dst_comp)}</span><span>${esc(r.auth_type)}</span><span>${esc(r.logon_type)}</span><span>${esc(r.auth_orient)}</span><span style="color:${r.success ? 'var(--text-2)' : 'var(--critical-fg)'}">${r.success ? 'Success' : 'Fail'}</span></div>
        ${lg.open === i ? `<pre class="doc">${esc(JSON.stringify(r, null, 2))}</pre>` : ''}</div>`).join('') || '<div class="state">Không có bản ghi khớp.</div>'}</div>
      <div class="pager"><button class="btn sm" id="lPrev" ${lg.page ? '' : 'disabled'}>← Trước</button>Trang ${lg.page + 1} / ${num(pages)}<button class="btn sm" id="lNext" ${lg.page + 1 < pages ? '' : 'disabled'}>Sau →</button></div></section>`;
}
function traceHtml(t, options) {
  const opts = options.map(o => `<option value="${o.id}" ${o.id === t.alert.id ? 'selected' : ''}>${esc(o.user)} · ${esc(o.short)} · D${o.day} ${pad(o.hour)}h</option>`).join('');
  return `<section class="panel panel-b" style="display:flex;flex-direction:column;gap:14px"><div class="chips" style="gap:10px"><label style="display:flex;align-items:center;gap:8px"><span class="sub" style="font-size:12px">Trace alert</span><select id="trA" class="ctl mono" style="font-size:12px">${opts}</select></label><span class="sub" style="font-size:12px">${esc(t.summary)} · ${num(t.events)} sự kiện trong 1 giờ${t.truncated ? ' (chỉ xét 10.000 sự kiện đầu)' : ''}</span></div>
    ${t.nodes.length ? `<div class="path">${t.nodes.map((n, i) => `<div>${i ? `<div class="edge ${esc(n.level)}"><span>${esc(n.edge)}</span><span class="ln"><i></i><svg width="8" height="10" viewBox="0 0 8 10" aria-hidden="true"><path d="M0 0l8 5-8 5z" fill="currentColor"/></svg></span><span class="tm">${esc(n.time)}</span></div>` : ''}<div class="node ${i ? esc(n.level) : 'start'}"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1"/><path d="M8 20h8M12 16v4"/></svg><b>${esc(n.name)}</b><span>${esc(n.role)}</span></div></div>`).join('')}</div>
    <div>${t.hops.map(h => `<div class="hop"><span class="mono sub" style="font-size:12px">${esc(h.t)}</span><span class="mono" style="font-size:12px">${esc(h.src)} → ${esc(h.dst)}</span><div style="display:flex;flex-direction:column;gap:4px"><span>${esc(h.what)}</span><span class="f ${esc(h.level)}">${esc(h.flag)}</span></div></div>`).join('')}</div>` : ''}
    <a href="#/alert/${t.alert.id}" style="font-size:12px">Mở alert liên quan →</a></section>`;
}
async function renderLogs(tok) {
  let body = '', trace = null, docs = null, opts = [];
  if (lg.tab === 0) {
    docs = await api('logs?' + params({ ...logQuery(), page: lg.page }));
  } else {
    const r = await api('alerts?' + params({ f: ['tactic:Lateral Movement'], sort: 'score', size: 50, asof: clock.t }));
    opts = r.rows;
    lg.traceAlert = lg.traceAlert || (opts[0] && opts[0].id);
    if (lg.traceAlert) {
      trace = await api('trace?alert=' + enc(lg.traceAlert));
      if (!opts.some(o => o.id === trace.alert.id)) opts = [trace.alert, ...opts];
    }
  }
  if (tok !== routeToken) return;
  body = lg.tab === 0 ? docsHtml(docs) : trace ? traceHtml(trace, opts) : '<div class="panel state">Chưa có alert lateral movement.</div>';
  const edit = lg.editing ? `<div class="editor"><code style="color:var(--accent-2);font-weight:600;font-size:12px">${esc(lg.editing)}</code><select id="edOp"><option value="is">là</option><option value="not" ${lg.edOp === 'not' ? 'selected' : ''}>không là</option></select><select id="edV" class="mono" style="min-width:160px">${lg.edVals.map(o => `<option value="${esc(o.v)}">${esc(o.v)}  (${num(o.n)})</option>`).join('')}</select><button class="btn sm cta" id="edOk">Áp dụng</button><button class="btn sm" id="edNo">Hủy</button></div>` : '<span class="sub" style="font-size:12px;color:var(--dim)">Bấm một trường ở cột bên trái để thêm filter</span>';
  view.innerHTML = `
    <div class="bar-filters"><select aria-label="Nguồn dữ liệu"><option>lanl-auth</option></select><label class="q" style="flex-basis:340px"><span>QUERY</span><input id="lq" value="${esc(lg.q)}" placeholder="tìm theo đầu giá trị ở mọi trường, vd. C586" aria-label="Truy vấn log"></label>${timeControls()}<button class="btn cta" id="lGo">Tìm</button></div>
    <div class="chips"><span class="lbl">Filter</span>${lg.filters.map((x, i) => chipHtml(`${x.neg ? 'NOT ' : ''}${x.f}: ${x.v}`, x.neg, i, 'rml')).join('')}${edit}</div>
    <div class="row"><aside class="panel fields" aria-label="Trường"><span class="ttl">TRƯỜNG</span>${LOG_FIELD_NAMES.map(f => `<button data-field="${f}" class="${lg.editing === f ? 'on' : ''}" aria-pressed="${lg.editing === f}"><code>${f}</code><span class="n">${docs && docs.distinct[f] !== undefined ? num(docs.distinct[f]) : ''}</span></button>`).join('')}</aside>
      <div class="col" style="flex:4 1 600px"><div class="tabs">${['Bản ghi', 'Trace phiên'].map((t, i) => `<button data-ltab="${i}" class="${i === lg.tab ? 'on' : ''}" aria-pressed="${i === lg.tab}">${t}</button>`).join('')}</div>${body}</div></div>`;
  const go = () => { lg.page = 0; lg.open = -1; route(); };
  const search = () => { lg.q = document.getElementById('lq').value.trim(); go(); };
  on('#lGo', 'click', search);
  on('#lq', 'keydown', e => { if (e.key === 'Enter') search(); });
  on('#lDay', 'change', e => { lg.day = e.target.value === '' ? null : +e.target.value; lg.h1 = 0; lg.h2 = 24; go(); });
  on('#lH1', 'change', e => { lg.h1 = +e.target.value; if (lg.h2 <= lg.h1) lg.h2 = lg.h1 + 1; go(); });
  on('#lH2', 'change', e => { lg.h2 = +e.target.value; if (lg.h1 >= lg.h2) lg.h1 = lg.h2 - 1; go(); });
  on('[data-rml]', 'click', e => { lg.filters.splice(+e.currentTarget.dataset.rml, 1); go(); });
  on('[data-ltab]', 'click', e => { lg.tab = +e.currentTarget.dataset.ltab; route(); });
  on('[data-doc]', 'click', e => { const i = +e.currentTarget.dataset.doc; lg.open = lg.open === i ? -1 : i; route(); });
  on('#lPrev', 'click', () => { lg.page--; lg.open = -1; route(); });
  on('#lNext', 'click', () => { lg.page++; lg.open = -1; route(); });
  on('#trA', 'change', e => { lg.traceAlert = e.target.value; route(); });
  on('[data-field]', 'click', async e => {
    const f = e.currentTarget.dataset.field;
    try { lg.edVals = await api('logs/values?' + params({ field: f, ...logQuery() })); lg.editing = f; lg.edOp = 'is'; route(); } catch (err) { toast(err.message, true); }
  });
  on('#edOp', 'change', e => { lg.edOp = e.target.value; });
  on('#edNo', 'click', () => { lg.editing = null; route(); });
  on('#edOk', 'click', () => {
    const v = document.getElementById('edV').value;
    if (v) { lg.filters = lg.filters.filter(x => !(x.f === lg.editing && x.v === v)).concat([{ f: lg.editing, v, neg: lg.edOp === 'not' }]); }
    lg.editing = null; go();
  });
  on('[data-heat]', 'mousemove', e => showTip(e, esc(e.currentTarget.dataset.heat)));
  on('[data-heat]', 'mouseleave', hideTip);
}

/* ---------- Điều hướng ---------- */
function applyLogParams(p) {
  if (![...p.keys()].length) return;
  lg.filters = LOG_FIELD_NAMES.filter(f => p.get(f)).map(f => ({ f, v: p.get(f), neg: false }));
  lg.day = p.get('day') ? +p.get('day') : null;
  lg.h1 = p.get('h1') ? +p.get('h1') : 0;
  lg.h2 = p.get('h2') ? +p.get('h2') : 24;
  lg.q = ''; lg.page = 0; lg.open = -1; lg.editing = null;
  lg.tab = p.get('tab') === 'trace' ? 1 : 0;
  if (p.get('alert')) lg.traceAlert = p.get('alert');
}
function applyAlertParams(p) {
  if (![...p.keys()].length) return;
  al.sel = emptySel();
  for (const k of Object.keys(al.sel)) if (p.get(k)) al.sel[k] = [p.get(k)];
  al.q = p.get('q') || ''; al.page = 0;
}
/* ---------- Đồng hồ phát lại: toàn bộ web chỉ thấy dữ liệu trước thời điểm này ---------- */
const currentPage = () => (location.hash.slice(1).split('?')[0].split('/').filter(Boolean)[0]) || 'dashboard';
function drawClock() {
  document.getElementById('clockText').textContent = `D${Math.floor(clock.t / 86400)} ${hhmm(clock.t)}`;
  document.getElementById('clkPlay').textContent = clock.playing ? '⏸ Tạm dừng' : '▶ Phát';
  document.getElementById('clkStep').disabled = clock.t >= clock.end;
  try { localStorage.setItem(CLOCK_KEY, String(clock.t)); } catch (_) { /* chỉ là tiện ích, bỏ qua */ }
}
function stopClock() { clock.playing = false; clearInterval(clock.timer); clock.timer = null; }
function setClock(t) {
  clock.t = Math.max(clock.start, Math.min(t, clock.end));
  if (clock.t >= clock.end) stopClock();
  drawClock();
  // Khi đang chạy chỉ vẽ lại Dashboard, để không xoá ghi chú hay ô lọc đang nhập ở màn khác
  const page = currentPage();
  if (page === 'dashboard' || (!clock.playing && (page === 'alerts' || page === 'logs'))) route();
}
function startClock() {
  stopClock();
  clock.playing = true;
  clock.timer = setInterval(() => setClock(clock.t + 3600), clock.speed);
  drawClock();
}
function initClock() {
  const [a, b] = health.alert_days;
  clock.start = a * 86400; clock.end = (b + 1) * 86400;
  document.getElementById('clkReset').textContent = `Về đầu D${a}`;
  let saved = NaN;
  try { saved = parseInt(localStorage.getItem(CLOCK_KEY), 10); } catch (_) { /* dùng mặc định */ }
  clock.t = saved >= clock.start && saved <= clock.end ? saved : clock.start + 86400;
  const byId = i => document.getElementById(i);
  byId('clkPlay').addEventListener('click', () => { clock.playing ? stopClock() : startClock(); drawClock(); });
  byId('clkStep').addEventListener('click', () => { stopClock(); setClock(clock.t + 3600); });
  byId('clkReset').addEventListener('click', () => { stopClock(); setClock(clock.start); });
  byId('clkEnd').addEventListener('click', () => { stopClock(); setClock(clock.end); });
  byId('clkSpeed').addEventListener('change', e => { clock.speed = +e.target.value; if (clock.playing) startClock(); });
  drawClock();
}
async function route() {
  const tok = ++routeToken;
  hideTip();
  const raw = location.hash.slice(1) || '/';
  const [path, qs] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  const name = parts[0] || 'dashboard';
  const search = new URLSearchParams(qs || '');
  document.querySelectorAll('.side a').forEach(a => a.classList.toggle('on', a.dataset.nav === (name === 'alert' ? 'alerts' : name)));
  // Chỉ áp tham số URL một lần, sau đó bỏ để thao tác trên trang không bị ghi đè khi vẽ lại
  if (qs) history.replaceState(null, '', '#' + path);
  if (!view.firstChild || view.dataset.route !== name + (parts[1] || '')) loading();
  view.dataset.route = name + (parts[1] || '');
  try {
    if (name === 'dashboard') await renderDashboard(tok);
    else if (name === 'alerts') { applyAlertParams(search); await renderAlerts(tok); }
    else if (name === 'alert' && parts[1]) await renderDetail(tok, parts[1]);
    else if (name === 'response') await renderResponse(tok, parts[1]);
    else if (name === 'logs') { applyLogParams(search); await renderLogs(tok); }
    else view.innerHTML = '<div class="panel state">Không có trang này.</div>';
  } catch (e) { if (tok === routeToken) showError(e); }
}
async function boot() {
  try {
    health = await api('health');
    const c = document.getElementById('conn');
    c.className = 'conn ' + (health.es === 'red' ? 'bad' : 'ok');
    document.getElementById('connText').textContent = 'ES ' + health.es;
  } catch (e) {
    document.getElementById('conn').className = 'conn bad';
    document.getElementById('connText').textContent = 'Mất kết nối ES';
  }
  document.getElementById('avatar').textContent = health.analyst.slice(0, 2).toUpperCase();
  document.getElementById('avatar').title = health.analyst;
  initClock();
  document.getElementById('globalSearch').addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    const q = e.target.value.trim();
    if (!q) return;
    location.hash = '#/alerts?q=' + enc(q);
  });
  window.addEventListener('hashchange', route);
  route();
}
boot();
