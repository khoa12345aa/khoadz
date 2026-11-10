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
function spark(arr) {
  if (arr.length < 2) return '';
  const mx = Math.max(...arr), mn = Math.min(...arr), r = (mx - mn) || 1;
  return arr.map((v, i) => `${i ? 'L' : 'M'}${(i / (arr.length - 1) * 100).toFixed(1)} ${(28 - (v - mn) / r * 26).toFixed(1)}`).join(' ');
}
function niceMax(v) {
  if (v <= 0) return 1;
  const m = 10 ** Math.floor(Math.log10(v));
  return [1, 1.5, 2, 3, 4, 5, 8, 10].map(x => x * m).find(x => x >= v);
}

/* ---------- Dashboard ---------- */
const dash = { tab: 0, day: null, chips: [], adding: false };
const DASH_FIELDS = { severity: SEV_ORDER, tactic: TACTICS, user: null };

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
  const rows = d.logs.timeline, H = 130;
  const main = linePlot(rows, 'n', H, '#22b8e0', true, 'tl-main');
  const fail = linePlot(rows, 'fail', 56, '#ff9f43', false, 'tl-fail');
  const peakI = rows.reduce((b, r, i) => r.n > rows[b].n ? i : b, 0);
  const peak = rows[peakI];
  const x = rows.length > 1 ? peakI / (rows.length - 1) * 100 : 50;
  const lx = Math.min(Math.max(x, 7), 93);
  const y = H - peak.n / main.max * (H - 2);
  const day = Math.floor(peak.t / 86400), hour = Math.floor(peak.t % 86400 / 3600);
  const marker = peak.n ? `<a class="spike" style="left:${lx}%;top:${y < 34 ? y + 10 : y - 30}px" href="#/logs?${params({ day, h1: hour, h2: Math.min(hour + (d.interval > 3600 ? 6 : 1), 24) })}">Đỉnh · ${compact(peak.n)}</a><div class="spike-dot" style="left:${x}%;top:${y}px"></div>` : '';
  const n = rows.length;
  const xt = n ? [0, .25, .5, .75, 1].map(f => `<span>${when(rows[Math.min(Math.round(f * (n - 1)), n - 1)].t)}</span>`).join('') : '';
  return `<div class="plot-title"><span class="swatch" style="background:#22b8e0"></span>Tất cả sự kiện</div>
    ${main.html.replace('data-plot>', 'data-plot>' + marker)}
    <div class="plot-title" style="margin-top:8px"><span class="swatch" style="background:#ff9f43"></span>Đăng nhập thất bại</div>
    ${fail.html}<div class="xaxis" style="margin:6px 0 0 44px">${xt}</div>`;
}
function bindTimeline(d) {
  const rows = d.logs.timeline;
  on('[data-plot]', 'mousemove', e => {
    const box = e.currentTarget.getBoundingClientRect();
    const i = Math.round((e.clientX - box.left) / box.width * (rows.length - 1));
    const r = rows[Math.max(0, Math.min(i, rows.length - 1))];
    view.querySelectorAll('[data-plot]').forEach(p => {
      let c = p.querySelector('.cross');
      if (!c) { c = document.createElement('div'); c.className = 'cross'; p.append(c); }
      c.style.left = (Math.max(0, Math.min(i, rows.length - 1)) / Math.max(rows.length - 1, 1) * 100) + '%';
    });
    showTip(e, `<b>${when(r.t)}</b><br>Sự kiện: ${num(r.n)}<br>Thất bại: ${num(r.fail)}`);
  });
  on('[data-plot]', 'mouseleave', () => { hideTip(); view.querySelectorAll('.cross').forEach(c => c.remove()); });
}
function donutHtml(sev, total) {
  const C = 2 * Math.PI * 52; let acc = 0;
  const arcs = SEV_ORDER.map(s => {
    const n = sev[s] || 0, len = total ? n / total * C : 0, gap = n ? 2 : 0;
    const o = n ? `<circle cx="70" cy="70" r="52" fill="none" stroke="${SEV[s][1]}" stroke-width="18" stroke-dasharray="${Math.max(0, len - gap).toFixed(2)} ${(C - len + gap).toFixed(2)}" stroke-dashoffset="${(-acc).toFixed(2)}" transform="rotate(-90 70 70)"><title>${SEV[s][0]}: ${n}</title></circle>` : '';
    acc += len; return o;
  }).join('');
  const label = SEV_ORDER.map(s => `${sev[s] || 0} ${s}`).join(', ');
  return `<div class="donut"><div class="ring"><svg viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="${total} alert: ${label}"><circle cx="70" cy="70" r="52" fill="none" stroke="#1c2840" stroke-width="18"/>${arcs}</svg>
    <div class="c"><b>${num(total)}</b><span class="sub">alert</span></div></div>
    <div class="legend">${SEV_ORDER.map(s => `<div><i style="background:${SEV[s][1]}"></i><a href="#/alerts?severity=${s}" style="color:inherit">${SEV[s][0]}</a><span class="n">${num(sev[s] || 0)}</span><span class="p">${total ? Math.round((sev[s] || 0) / total * 100) : 0}%</span></div>`).join('')}</div></div>`;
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
function tacticsHtml(list) {
  const by = new Map(list.map(t => [t.name, t]));
  const names = [...TACTICS.filter(n => by.has(n)), ...list.map(t => t.name).filter(n => !TACTICS.includes(n)), ...TACTICS.filter(n => !by.has(n))];
  const max = Math.max(1, ...list.map(t => t.n));
  return `<div class="tactics">${names.map(n => {
    const t = by.get(n), v = t ? t.n : 0, a = v / max;
    return `<a class="tactic ${a > .7 ? 'hot' : a > .25 ? 'mid' : ''}" href="#/alerts?tactic=${enc(n)}"><span style="font-size:12px">${esc(n)}</span><b>${num(v)}</b><span class="sub">${t ? esc(t.tech.join(' · ')) : 'chưa ghi nhận'}</span></a>`;
  }).join('')}</div>`;
}
function recentHtml(rows) {
  if (!rows.length) return '<div class="state">Không có alert trong khoảng này.</div>';
  return `<div class="tbl recent">${rows.map(a => `<div class="tr">
    <span class="mono" style="color:var(--muted)">D${a.day} ${pad(a.hour)}:00</span>
    <span><a class="mono" href="#/alert/${a.id}">${esc(a.short)}</a></span>${sevBadge(a.severity)}
    <span class="mono"><a href="${logLink(a.user, a.day, a.hour)}">${esc(a.user)}</a></span>
    <span title="${esc(a.desc)}">${esc(a.desc)}</span>
    <code style="color:var(--accent-2);font-size:11px">${esc(a.mitre.technique_id)}</code>${pill(a.status)}</div>`).join('')}</div>`;
}
function dashQuery() {
  return params({ day: dash.day, f: dash.chips.filter(c => !c.neg).map(c => `${c.f}:${c.v}`), nf: dash.chips.filter(c => c.neg).map(c => `${c.f}:${c.v}`) });
}
async function renderDashboard(tok) {
  const d = await api('dashboard?' + dashQuery());
  if (tok !== routeToken) return;
  const a = d.alerts, l = d.logs;
  document.getElementById('bellN').textContent = a.open_critical;
  document.getElementById('bellN').hidden = !a.open_critical;
  const idx = l.daily.findIndex(x => x.day === dash.day);
  const delta = key => { if (idx < 1) return 'toàn kỳ đang chọn'; const p = l.daily[idx - 1][key], c = l.daily[idx][key]; if (!p) return 'không có hôm trước'; const v = Math.round((c - p) / p * 100); return `${v >= 0 ? '▲' : '▼'} ${Math.abs(v)}% so với D${dash.day - 1}`; };
  const kpis = [
    ['SỰ KIỆN XÁC THỰC', compact(l.total), '#4cc9ec', l.daily.map(x => x.n), delta('n')],
    ['ĐĂNG NHẬP THẤT BẠI', compact(l.fail), '#ff9f43', l.daily.map(x => x.fail), delta('fail')],
    ['ALERT ĐANG MỞ', num(a.open), '#e6ecf5', a.daily.map(x => x.n), `trên tổng ${num(a.total)} alert`],
    ['CRITICAL ĐANG MỞ', num(a.open_critical), '#ff8f8b', a.daily.map(x => x.critical), `${num(a.severity.critical || 0)} critical trong kỳ`],
    ['USER HOẠT ĐỘNG', num(l.users), '#e6ecf5', [], 'chỉ tính user đã nạp log'],
    ['MÁY ĐÍCH MỚI', compact(a.new_dst), '#f5d046', a.daily.map(x => x.new_dst), 'cộng từ các alert trong kỳ'],
  ];
  const adder = dash.adding ? (() => {
    const vals = DASH_FIELDS[dash.addField || 'severity'];
    return `<span class="editor"><select id="dfF">${Object.keys(DASH_FIELDS).map(k => `<option ${k === (dash.addField || 'severity') ? 'selected' : ''}>${k}</option>`).join('')}</select>
      <select id="dfOp"><option value="is">là</option><option value="not">không là</option></select>
      ${vals ? `<select id="dfV">${vals.map(v => `<option>${esc(v)}</option>`).join('')}</select>` : '<input id="dfV" placeholder="U66@DOM1">'}
      <button class="btn sm cta" id="dfOk">Áp dụng</button><button class="btn sm" id="dfNo">Hủy</button></span>`;
  })() : '<button class="btn outline" id="dfAdd">+ Thêm filter</button>';
  const tab = dash.tab;
  const sect = (tabs, html) => tabs.includes(tab) ? html : '';
  const time = `<section class="panel grow2"><div class="panel-h"><h2>Sự kiện xác thực theo thời gian</h2><span class="sub">mỗi ${d.interval === 1800 ? '30 phút' : '6 giờ'} · log của ${num(l.users)} user trong kỳ</span></div><div class="panel-b">${timelineHtml(d)}</div></section>`;
  const donut = `<section class="panel grow1"><div class="panel-h"><h2>Alert theo severity</h2></div>${donutHtml(a.severity, a.total)}</section>`;
  const heat = `<section class="panel grow2"><div class="panel-h"><h2>Đăng nhập thất bại · ngày × giờ</h2><span class="sub">D${d.heat_days[0]}–D${d.heat_days[1]}</span></div><div class="panel-b">${heatHtml(d)}</div></section>`;
  const mix = `<section class="panel grow1"><div class="panel-h"><h2>Kiểu xác thực</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:14px">${mixHtml('AUTH TYPE', l.auth)}${mixHtml('LOGON TYPE', l.logon)}</div></section>`;
  const tac = `<section class="panel grow-t"><div class="panel-h"><h2>MITRE ATT&amp;CK · tactic</h2></div><div class="panel-b">${tacticsHtml(a.tactics)}</div></section>`;
  const maxU = Math.max(1, ...a.users.map(u => u.n));
  const users = `<section class="panel grow-t"><div class="panel-h"><h2>Top user nhiều alert</h2><span class="sub ml">số alert · điểm cao nhất</span></div><div style="padding:4px 14px 10px">${a.users.map((u, i) => `<div class="urow"><span class="mono sub">${i + 1}</span><a class="mono" href="#/alerts?user=${enc(u.name)}">${esc(u.name)}</a><span class="mono num">${u.n}</span><span class="meter"><span><i style="width:${u.n / maxU * 100}%;background:${u.score >= .999 ? '#f0524f' : u.score >= .998 ? '#ff9f43' : '#f5d046'}"></i></span><span class="mono" style="font-size:11px">${dec(u.score, 3)}</span></span></div>`).join('') || '<div class="state">Không có dữ liệu.</div>'}</div></section>`;
  const maxH = Math.max(1, ...Object.values(l.hosts));
  const hosts = `<section class="panel grow-t"><div class="panel-h"><h2>Máy đích nhận nhiều xác thực</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:9px">${Object.entries(l.hosts).map(([k, v]) => `<div class="hrow"><a class="mono" href="#/logs?${params({ dst_comp: k, day: dash.day })}">${esc(k)}</a><div class="t"><i style="width:${v / maxH * 100}%"></i></div><span class="mono num" style="color:var(--text-2)">${compact(v)}</span></div>`).join('')}</div></section>`;
  view.innerHTML = `
    <div class="tabs">${['Tổng quan bảo mật', 'Xác thực', 'Lateral movement'].map((t, i) => `<button data-tab="${i}" class="${i === tab ? 'on' : ''}" aria-pressed="${i === tab}">${t}</button>`).join('')}</div>
    <div class="chips"><span class="lbl">Filter</span>${dash.chips.map((c, i) => chipHtml(`${c.neg ? 'NOT ' : ''}${c.f}: ${c.v}`, c.neg, i, 'rm')).join('')}${adder}</div>
    <div class="kpis">${kpis.map(k => `<div class="panel kpi"><span class="k">${k[0]}</span><div class="v"><b style="color:${k[2]}">${k[1]}</b>${k[3].length > 1 ? `<svg viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true"><path d="${spark(k[3])}" fill="none" stroke="${k[2]}" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>` : ''}</div><span class="d">${esc(k[4])}</span></div>`).join('')}</div>
    <div class="row fill">${sect([0, 1], time)}${sect([0], donut)}</div>
    <div class="row fill">${sect([0, 1], heat)}${sect([0, 1], mix)}</div>
    <div class="row fill">${sect([0, 2], tac)}${sect([0, 2], users)}${sect([0, 2], hosts)}</div>
    ${sect([0, 2], `<section class="panel"><div class="panel-h"><h2>Alert mới nhất</h2><a class="ml" style="font-size:12px" href="#/alerts">Mở danh sách →</a></div>${recentHtml(a.recent)}</section>`)}`;
  on('[data-tab]', 'click', e => { dash.tab = +e.currentTarget.dataset.tab; route(); });
  on('[data-rm]', 'click', e => { dash.chips.splice(+e.currentTarget.dataset.rm, 1); route(); });
  on('#dfAdd', 'click', () => { dash.adding = true; route(); });
  on('#dfNo', 'click', () => { dash.adding = false; route(); });
  on('#dfF', 'change', e => { dash.addField = e.target.value; route(); });
  on('#dfOk', 'click', () => {
    const v = document.getElementById('dfV').value.trim();
    if (v) dash.chips.push({ f: dash.addField || 'severity', v, neg: document.getElementById('dfOp').value === 'not' });
    dash.adding = false; route();
  });
  on('[data-heat]', 'mousemove', e => showTip(e, esc(e.currentTarget.dataset.heat)));
  on('[data-heat]', 'mouseleave', hideTip);
  bindTimeline(d);
}

/* ---------- Danh sách alert ---------- */
const FACETS = [['severity', 'SEVERITY'], ['status', 'TRẠNG THÁI'], ['tactic', 'MITRE TACTIC'], ['rule', 'RULE KHỚP']];
const emptySel = () => ({ severity: [], status: [], tactic: [], rule: [], user: [] });
const al = { sel: { ...emptySel(), status: ['new', 'in_progress'] }, q: '', page: 0, sort: 'time', picked: new Set(), open: { severity: true, status: true } };
const SAVE_KEY = 'soc-ueba-alert-filter';
try { const s = JSON.parse(localStorage.getItem(SAVE_KEY)); if (s) { al.sel = { ...emptySel(), ...s.sel }; al.q = s.q || ''; } } catch (_) { /* không có bộ lọc đã lưu */ }

const alertFilters = () => Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => `${k}:${v}`));
const facetLabel = (k, v) => k === 'severity' ? (SEV[v] ? SEV[v][0] : v) : k === 'status' ? (STATUS[v] || v) : k === 'rule' ? (v === '(none)' ? 'Không khớp rule' : v.replace('sigma_', '')) : v;
function facetValues(k, counts) {
  const fixed = k === 'severity' ? SEV_ORDER : k === 'status' ? Object.keys(STATUS) : Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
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
  const qs = params({ q: al.q, f: alertFilters(), page: al.page, sort: al.sort });
  const d = await api('alerts?' + qs);
  if (tok !== routeToken) return;
  const chips = Object.entries(al.sel).flatMap(([k, vals]) => vals.map(v => ({ k, v })));
  const pages = Math.max(1, Math.ceil(d.total / d.size));
  view.innerHTML = `
    <div class="chips" style="gap:10px"><h1>Alert</h1><span class="mono sub" style="font-size:12px">${num(d.total)} khớp</span>
      <div class="ml" style="display:flex;gap:8px"><button class="btn" id="saveF">Lưu bộ lọc</button><a class="btn" href="/api/alerts.csv?${params({ q: al.q, f: alertFilters() })}">Xuất CSV</a></div></div>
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
  const scores = [['Baseline (StatBaseline)', f.score_stat, '25%'], ['Autoencoder', f.score_ae, '25%'], ['Isolation Forest', f.score_if, '35%'], ['Rule', f.score_rule, '15%']];
  const maxN = Math.max(1, ...d.history.map(x => x.n));
  const zc = z => Math.abs(z) >= 10 ? 'var(--critical-fg)' : Math.abs(z) >= 3 ? 'var(--high-fg)' : 'var(--text-2)';
  view.innerHTML = `
    <div class="chips" style="gap:12px"><h1 style="font-size:20px">${esc(a.title)}</h1><span class="badge-sev badge-${a.severity}">${a.severity.toUpperCase()}</span>${pill(a.status)}
      <div class="ml" style="display:flex;gap:8px"><a class="btn" href="${logLink(a.user, a.day, a.hour)}">Tra log user</a><a class="btn" href="#/logs?tab=trace&alert=${a.id}">Trace phiên</a><a class="btn cta" href="#/response/${a.id}">Xử lý</a></div></div>
    <div class="facts"><div><span>Alert ID</span><b title="${esc(a.id)}">${esc(a.short)}</b></div><div><span>User</span><b>${esc(a.user)}</b></div><div><span>Cửa sổ</span><b>D${a.day} ${pad(a.hour)}:00–${pad(a.hour + 1)}:00</b></div><div><span>Máy nguồn → đích chính</span><b>${esc(a.src)} → ${esc(a.dst)}</b></div><div><span>Điểm gộp</span><b style="color:var(--critical-fg)">${dec(a.score, 4)}</b></div></div>
    <div class="row"><div class="col" style="flex:3 1 560px">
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
const AUDIT_NOTE = a => `${STATUS[a.from] || a.from} → ${STATUS[a.to] || a.to}${a.note ? ` · "${a.note}"` : ''}`;
async function renderResponse(tok, id) {
  const q = await api('alerts?' + params({ f: ['status:new', 'status:in_progress'], sort: 'score', size: 50 }));
  if (tok !== routeToken) return;
  const current = id || (q.rows[0] && q.rows[0].id);
  if (!current) { view.innerHTML = '<div class="panel state">Không còn alert chờ xử lý.</div>'; return; }
  const d = await api('alerts/' + enc(current));
  if (tok !== routeToken) return;
  const a = d.alert, decided = a.status === 'approved' || a.status === 'rejected';
  const decide = async (status, note) => { try { await setStatus([a.id], status, note); toast(`Đã ghi: ${STATUS[status]}`); route(); } catch (e) { toast(e.message, true); } };
  view.innerHTML = `<div class="row">
    <section class="panel queue" aria-label="Hàng đợi"><div class="panel-h"><h2>Chờ xử lý</h2><span class="sub ml">${num(q.total)} alert</span></div>
      <div class="queue-list">${q.rows.map(x => `<a class="q-item ${x.id === current ? 'on' : ''}" href="#/response/${x.id}"><div style="display:flex;align-items:center;gap:8px"><code style="color:var(--accent-2);font-size:12px">${esc(x.short)}</code><span class="badge-sev badge-${x.severity}" style="padding:1px 6px;font-size:11px">${SEV[x.severity][0]}</span><span class="sub ml">${x.has_agent ? 'Agent xong' : 'Chưa chạy'}</span></div><span>${esc(x.title)}</span><span class="mono sub" style="font-size:12px">${esc(x.user)} · D${x.day} ${pad(x.hour)}:00</span></a>`).join('')}</div>
      ${q.total > q.rows.length ? `<div class="pager">Hiển thị ${q.rows.length} alert điểm cao nhất</div>` : ''}</section>
    <div class="col" style="flex:3 1 560px">
      <div class="chips" style="gap:12px"><h1 style="font-size:20px">${esc(a.short)} · ${esc(a.user)}</h1><span class="badge-sev badge-${a.severity}">${a.severity.toUpperCase()}</span>${pill(a.status)}<a class="ml" href="#/alert/${a.id}">Xem chi tiết alert →</a></div>
      <section class="panel"><div class="panel-h"><h2>Agent điều tra</h2><button class="btn primary ml" disabled title="AI Agent chưa được tích hợp">Chạy Agent</button></div><div class="panel-b" style="display:flex;flex-direction:column;gap:12px">${agentPanel(d.agent_analysis)}</div></section>
      <section class="panel"><div class="panel-h"><h2>Quyết định của analyst</h2></div><div class="panel-b" style="display:flex;flex-direction:column;gap:10px">
        ${decided ? `<div class="box" style="flex-direction:row;align-items:center;flex-wrap:wrap;gap:12px"><b>${STATUS[a.status]}</b><span>bởi <code>${esc(d.reviewed_by)}</code> lúc ${realTime(d.reviewed_at)}</span><button class="btn ml" id="undo">Hoàn tác</button></div>` : `
        ${d.agent_analysis ? '' : '<span class="sub">Chưa có kết luận của Agent, quyết định này hoàn toàn của analyst.</span>'}
        <label style="display:flex;flex-direction:column;gap:6px"><span class="sub">Ghi chú (lưu vào nhật ký)</span><textarea id="note" rows="3" maxlength="2000"></textarea></label>
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center"><button class="btn big primary" data-st="approved">Duyệt</button><button class="btn big danger" data-st="rejected">Từ chối</button>${a.status === 'new' ? '<button class="btn big" data-st="in_progress">Nhận xử lý</button>' : ''}<span class="sub">Người duyệt: <code>${esc(health.analyst)}</code></span></div>`}</div></section>
      <section class="panel"><div class="panel-h"><h2>Nhật ký xử lý</h2></div><div class="panel-b"><div class="tbl audit"><div class="tr head"><span>THỜI GIAN</span><span>NGƯỜI / HỆ THỐNG</span><span>HÀNH ĐỘNG</span></div>
        <div class="tr"><span class="mono" style="color:var(--muted)">D${a.day} ${pad(a.hour)}:00</span><code>system</code><span>Tạo alert, điểm gộp ${dec(a.score, 4)} (${a.severity})</span></div>
        ${d.audit.map(x => `<div class="tr"><span class="mono" style="color:var(--muted)">${realTime(x.ts)}</span><code>${esc(x.actor)}</code><span>${esc(AUDIT_NOTE(x))}</span></div>`).join('')}</div></div></section>
    </div></div>`;
  on('[data-st]', 'click', e => decide(e.currentTarget.dataset.st, document.getElementById('note').value));
  on('#undo', 'click', () => decide('new', 'Hoàn tác quyết định'));
}

/* ---------- Tra log + Trace ---------- */
const lg = { q: '', filters: [], day: null, h1: 0, h2: 24, page: 0, tab: 0, open: -1, editing: null, edVals: [], edOp: 'is', traceAlert: null };
const LOG_FIELD_NAMES = ['user', 'dst_user', 'src_comp', 'dst_comp', 'auth_type', 'logon_type', 'auth_orient', 'success', 'redteam'];
const logQuery = () => ({ q: lg.q, f: lg.filters.filter(x => !x.neg).map(x => `${x.f}:${x.v}`), nf: lg.filters.filter(x => x.neg).map(x => `${x.f}:${x.v}`), day: lg.day, h1: lg.day === null ? undefined : lg.h1, h2: lg.day === null ? undefined : lg.h2 });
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
    const r = await api('alerts?' + params({ f: ['tactic:Lateral Movement'], sort: 'score', size: 50 }));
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
async function route() {
  const tok = ++routeToken;
  hideTip();
  const raw = location.hash.slice(1) || '/';
  const [path, qs] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  const name = parts[0] || 'dashboard';
  const search = new URLSearchParams(qs || '');
  document.querySelectorAll('.side a').forEach(a => a.classList.toggle('on', a.dataset.nav === (name === 'alert' ? 'alerts' : name)));
  document.getElementById('dayPick').hidden = name !== 'dashboard';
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
  const [a, b] = health.alert_days;
  const pick = document.getElementById('dayPick');
  let html = `<option value="">Toàn kỳ test · D${a}–D${b}</option>`;
  for (let d = b; d >= a; d--) html += `<option value="${d}">D${d}</option>`;
  pick.innerHTML = html;
  pick.addEventListener('change', e => { dash.day = e.target.value === '' ? null : +e.target.value; route(); });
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
