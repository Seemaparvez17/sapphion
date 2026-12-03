// App shell: sidebar state, data-source switcher + persistent indicator, research warning banner, page dispatch.
import { get } from './api.js';
import { current, go, href } from './router.js';
import { esc, errorBox } from './components.js';
import * as overview from './pages/overview.js';
import * as alerts from './pages/alerts.js';
import * as agents from './pages/agents.js';
import * as explorer from './pages/explorer.js';
import * as investigations from './pages/investigations.js';
import * as research from './pages/research.js';

const PAGES = { overview, alerts, agents, explorer, investigations, case: investigations, research };
const TITLES = { overview: 'Command Center', alerts: 'Alert Center', agents: 'Agent Workspace', explorer: 'Threat Explorer',
                 investigations: 'Investigations', case: 'Investigations', research: 'Research Analytics' };
export const ctx = { sources: {}, runs: {} };
let renderSeq = 0;

async function boot() {
  const [s, r] = await Promise.all([get('/api/sources'), get('/api/research')]);
  ctx.sources = s.sources; for (const run of r.runs) ctx.runs[run.run] = run;
  const sel = document.getElementById('source-select');
  sel.innerHTML = Object.entries(ctx.sources).map(([k, v]) => `<option value="${esc(k)}" ${v.available ? '' : 'disabled'}>${esc(v.label)}${v.available ? '' : ' (missing)'}</option>`).join('');
  sel.addEventListener('change', () => {          // switching source refreshes the whole view; filters reset, page kept
    const { page } = current(); const target = page === 'case' ? 'alerts' : page;
    location.hash = href(target, { source: sel.value }).slice(1);
  });
  addEventListener('hashchange', render);
  if (!location.hash) go('overview', { source: 'live' }); else render();
}

export async function render() {
  const seq = ++renderSeq; const route = current(); const src = route.params.source || 'live';
  const meta = ctx.sources[src];
  const view = document.getElementById('view');
  if (!meta) { view.innerHTML = errorBox(new Error(`Unknown data source "${src}".`)); return; }
  document.getElementById('source-select').value = src;
  const badge = document.getElementById('source-badge');
  badge.className = 'source-badge ' + meta.kind; badge.textContent = meta.kind === 'live' ? 'LIVE · synthetic demo' : 'RESEARCH · read-only';
  const banner = document.getElementById('banner'); const run = ctx.runs[src];
  banner.hidden = meta.kind === 'live';
  if (run) banner.innerHTML = `<b>${esc((run.kind || 'Research data').replace(/^./, c => c.toUpperCase()))}.</b> ${esc(run.warning || '')} <span class="muted small">Evidence: ${esc(run.evidence_level || '')}.</span>`;
  document.querySelectorAll('#nav a').forEach(a => {
    a.classList.toggle('on', a.dataset.page === route.page || (route.page === 'case' && a.dataset.page === 'investigations'));
    a.href = href(a.dataset.page, { source: src });
  });
  document.getElementById('crumbs').innerHTML = esc(TITLES[route.page] || '') + (route.page === 'case' ? ` <span class="muted">/ Case #${esc(route.id)}</span>` : '');
  const mod = PAGES[route.page];
  if (!mod) { view.innerHTML = errorBox(new Error('Page not found')); return; }
  view.innerHTML = '<div class="empty">Loading…</div>';
  try {
    const html = await mod.render(route, meta, ctx);
    if (seq !== renderSeq) return;               // a newer navigation won
    view.innerHTML = typeof html === 'string' ? html : '';
    if (mod.mount) mod.mount(view, route, meta, ctx);
  } catch (e) { if (seq === renderSeq) view.innerHTML = errorBox(e); }
}

boot().catch(e => { document.getElementById('view').innerHTML = errorBox(e); });
