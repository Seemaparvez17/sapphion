// Shared UI building blocks. Every value from the API passes through esc() before reaching innerHTML.
import { href } from './router.js';

export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const num = v => (v == null ? '–' : Number(v).toLocaleString());
export const pct = (v, d = 1) => (v == null || Number.isNaN(v) ? '–' : (100 * v).toFixed(d) + '%');
export const ratio = (a, b, d = 1) => (b ? (100 * a / b).toFixed(d) + '%' : '–');
export const time = ts => (ts == null ? '–' : new Date(ts * 1000).toLocaleString([], { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }));
export const DAY = { monday: 'Mon', tuesday: 'Tue', wednesday: 'Wed', thursday: 'Thu', friday: 'Fri' };

export function link(page, params, text, id = null, cls = '') { return `<a class="${cls}" href="${href(page, params, id)}">${text}</a>`; }
export function hostLink(h) { return link('explorer', { host: h }, esc(h)); }
export function caseLink(id, text) { return link('case', {}, text ?? '#' + esc(id), id); }

export function tile(label, value, page, params, note = '', tone = '') {
  const n = Number(String(value).replace(/,/g, ''));
  const inner = `<b ${Number.isFinite(n) ? `data-count="${n}"` : ''}>${esc(value)}</b><span>${esc(label)}</span>${note ? `<span class="small muted">${esc(note)}</span>` : ''}`;
  const cls = `tile ${tone ? 't-' + tone : ''}`;
  return page ? `<a class="${cls}" href="${href(page, params)}">${inner}<span class="go">Open cases →</span></a>` : `<div class="${cls}">${inner}</div>`;
}
export function verdict(name, mal) { return `<span class="v ${mal ? 'mal' : 'ben'}" title="${esc(name)}: ${mal ? 'malicious' : 'benign'}"><i></i>${esc(name)}</span>`; }
export function agentsMini(c) { return `<span class="agents-mini">${verdict('T', c.tri)}${verdict('W', c.wd)}${verdict('P', c.peer)}</span>`; }
export const OUTCOME = { tp: 'Attack, sent to analysts', fp: 'False alarm sent', fn: 'Attack missed', tn: 'Benign, auto-closed' };
export function outcome(o) { return o ? `<span class="status ${esc(o)}">${esc(OUTCOME[o] || o)}</span>` : ''; }
export function risk(r) { return `<span class="risk ${r >= 50 ? 'hi' : r >= 25 ? 'md' : ''}">${r == null ? '–' : Math.round(r)}</span>`; }
export const PATTERN = { '000': 'No agent', '100': 'Triage only', '010': 'Watchdog only', '001': 'Peer only', '110': 'Triage + watchdog', '101': 'Triage + peer', '011': 'Watchdog + peer', '111': 'All three' };
export function reason(route) { return esc(String(route || '').replace(/^analyst review required:? ?/, 'Analyst review: ')); }

export function card(title, body, extra = '') { return `<section class="card"><div class="card-h"><h2>${title}</h2>${extra}</div>${body}</section>`; }
export function empty(msg) { return `<div class="empty">${esc(msg)}</div>`; }
export function errorBox(e) { return `<div class="err"><b>Couldn't load this view.</b> ${esc(e.message || e)}</div>`; }

export function table(cols, rows, onRow) {   // cols: [{h, f(row) -> html, cls}]
  if (!rows.length) return empty('No matching records.');
  return `<table><thead><tr>${cols.map(c => `<th class="${c.cls || ''}">${esc(c.h)}</th>`).join('')}</tr></thead><tbody>` +
    rows.map((r, i) => `<tr ${onRow ? `class="click" data-row="${i}" tabindex="0"` : ''}>${cols.map(c => `<td class="${c.cls || ''}">${c.f(r)}</td>`).join('')}</tr>`).join('') + '</tbody></table>';
}
export function bindRows(root, rows, onRow) {
  root.querySelectorAll('tr.click').forEach(tr => {
    const open = e => { if (e.target.closest('a,button,input,select')) return; onRow(rows[+tr.dataset.row]); };
    tr.addEventListener('click', open); tr.addEventListener('keydown', e => e.key === 'Enter' && open(e));
  });
}
export function pager(data, toPage) {
  return `<div class="pager small"><span class="muted">${num(data.total)} records · page ${data.page} of ${data.pages}</span>
    <a ${data.page > 1 ? `href="${toPage(data.page - 1)}"` : 'aria-disabled="true"'}>← Previous</a>
    <a ${data.page < data.pages ? `href="${toPage(data.page + 1)}"` : 'aria-disabled="true"'}>Next →</a></div>`;
}
export function bars(items, label, value, max, linkFn) {
  const m = max ?? Math.max(1, ...items.map(value));
  return items.map(it => `<div class="bar-row"><span>${linkFn ? linkFn(it) : esc(label(it))}</span><div class="bar-track"><div class="bar-fill" style="width:${100 * value(it) / m}%"></div></div><span class="num">${num(value(it))}</span></div>`).join('');
}
export function kv(obj) { return `<dl class="kv">${Object.entries(obj).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`; }

// Hover tooltips for any element with data-tip (charts, nodes).
export function bindTips(root) {
  const tip = document.getElementById('tip');
  root.querySelectorAll('[data-tip]').forEach(el => {
    const show = e => { tip.textContent = el.dataset.tip; tip.style.display = 'block';
      const r = el.getBoundingClientRect(); tip.style.left = Math.min(innerWidth - 350, (e.clientX ?? r.right) + 14) + 'px'; tip.style.top = ((e.clientY ?? r.top) + 14) + 'px'; };
    const hide = () => (tip.style.display = 'none');
    el.addEventListener('mousemove', show); el.addEventListener('focus', show); el.addEventListener('mouseleave', hide); el.addEventListener('blur', hide);
  });
}

// Minimal, safe Markdown -> HTML for committed reports (headings, tables, lists, bold, code). Input is escaped first.
export function markdown(md) {
  const inline = s => esc(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`(.+?)`/g, '<code>$1</code>');
  const out = []; const lines = md.split('\n'); let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (/^\|/.test(l)) {
      const rows = []; while (i < lines.length && /^\|/.test(lines[i])) rows.push(lines[i++]);
      const cells = r => r.replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map(c => c.trim().replace(/\\\|/g, '|'));
      const body = rows.filter((r, k) => !(k === 1 && /^\|[\s:|-]+\|$/.test(r)));
      out.push('<table>' + body.map((r, k) => `<tr>${cells(r).map(c => k === 0 ? `<th>${inline(c)}</th>` : `<td>${inline(c)}</td>`).join('')}</tr>`).join('') + '</table>');
      continue;
    }
    const h = l.match(/^(#{1,3}) (.*)/);
    if (h) out.push(`<h${h[1].length + 1}>${inline(h[2])}</h${h[1].length + 1}>`);
    else if (/^\s*[-*] /.test(l)) { const it = []; while (i < lines.length && /^\s*[-*] /.test(lines[i])) it.push(lines[i++].replace(/^\s*[-*] /, '')); out.push('<ul>' + it.map(x => `<li>${inline(x)}</li>`).join('') + '</ul>'); continue; }
    else if (/^> /.test(l)) out.push(`<p class="readonly">${inline(l.slice(2))}</p>`);
    else if (l.trim()) out.push(`<p>${inline(l)}</p>`);
    i++;
  }
  return `<div class="md">${out.join('')}</div>`;
}

// Animated count-up for tiles (respects reduced motion).
export function countUp(root) {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  root.querySelectorAll('[data-count]').forEach(el => {
    const end = +el.dataset.count; if (!end) return; const t0 = performance.now(), dur = 700;
    const step = t => { const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3); el.textContent = Math.round(end * e).toLocaleString(); if (k < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  });
}
