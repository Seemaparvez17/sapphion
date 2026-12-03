// 03 Agent Workspace: per-agent performance, agreement/disagreement patterns, agent security and the analyst team (live).
import { get, post } from '../api.js';
import { card, esc, num, pct, ratio, table, bindRows, link, PATTERN, time, kv } from '../components.js';
import { go } from '../router.js';
import { render as rerender } from '../app.js';

let last = null, team = null;
export async function render(route, meta) {
  const src = route.params.source || 'live';
  if (!meta.cases) return `<div class="err">This source has configuration-level metrics only. ${link('research', {}, 'Open Research Analytics →')}</div>`;
  const d = await get('/api/agents', { source: src }); last = d; const research = meta.kind === 'research'; const scope = research ? { test_days: 1 } : {};
  const key = { triage: 'triage', watchdog: 'watchdog', peer: 'peer' };
  const cards = Object.entries(d.agents).map(([a, s]) => `<section class="card"><div class="card-h"><h2>${esc(a[0].toUpperCase() + a.slice(1))} agent</h2>
      ${link('alerts', { agent: key[a], ...scope }, `${num(s.flagged)} flagged →`)}</div>
      <p class="small muted">${esc(d.descriptions[a])}</p>
      ${kv({ Recall: pct(s.recall), Precision: pct(s.precision), 'False-positive rate': pct(s.fp_rate),
             'Attacks it flagged': link('alerts', { agent: key[a], truth: 'malicious', ...scope }, num(s.tp)),
             'Benign it flagged': link('alerts', { agent: key[a], truth: 'benign', ...scope }, num(s.fp)) })}</section>`).join('');
  const pat = table([
    { h: 'Agents saying malicious', f: x => esc(PATTERN[x.pattern]) }, { h: 'Cases', f: x => num(x.cases), cls: 'r' },
    { h: 'Attacks', f: x => num(x.malicious), cls: 'r' }, { h: 'Attack share', f: x => ratio(x.malicious, x.cases), cls: 'r' },
    { h: 'Sent to analysts', f: x => num(x.escalated), cls: 'r' }, { h: 'Sent only because agents disagreed', f: x => num(x.only_by_disagreement), cls: 'r' },
  ], d.patterns, true);
  let live = '';
  if (!research) {
    const st = await get('/api/state'); team = st;
    const perms = Object.entries(st.permissions).map(([a, p]) => `<tr><td>${esc(a)}</td><td>${p.length ? p.map(x => esc(st.actions_catalog[x].label)).join('; ') : '<span class="muted">none: read and recommend only</span>'}</td></tr>`).join('');
    live = `<div class="grid g2">${card('Agent security events', d.guard.length ? `<table><tr><th>Time</th><th>Layer</th><th>Type</th><th>Agent</th><th>What happened</th><th>Outcome</th><th>Case</th></tr>${d.guard.map(g => `<tr><td class="small">${time(g.ts)}</td><td>${esc(g.layer)}</td><td>${esc(g.kind)}</td><td>${esc(g.agent)}</td><td>${esc(g.detail)}</td><td>${esc(g.outcome)}</td><td>${g.case_id ? link('case', {}, '#' + g.case_id, g.case_id) : ''}</td></tr>`).join('')}</table>` : '<div class="empty">No events yet. Run the red-team test from the Command Center.</div>')}
      ${card('What each agent may do alone', `<table>${perms}</table><p class="small muted">Everything else needs analyst approval. The executor signs allowed actions; the actuator re-checks signature and policy before anything runs.</p>`)}</div>
      ${card('Analyst team', `<table><tr><th>Name</th><th>Role</th><th>Skills</th><th class="r">Cases</th><th></th></tr>${st.analysts.map((a, i) => `<tr><td><b>${esc(a.name)}</b></td><td>${esc(a.role)}</td><td>${esc(a.skills)}</td><td class="r">${a.cases}</td><td><button data-hire="${i}" class="${a.hired ? '' : 'primary'}">${a.hired ? 'Release' : 'Hire'}</button></td></tr>`).join('')}</table>`, '<span class="small muted">simulated profiles; cases route by skill</span>')}`;
  }
  return `<div class="grid g3">${cards}</div>${card('Agreement and disagreement', pat, '<span class="small muted">Click a row to open those cases</span>')}${live}`;
}

export function mount(root, route) {
  const scope = (route.params.source || 'live') === 'live' ? {} : { test_days: 1 };
  if (last) bindRows(root, last.patterns, x => go('alerts', { pattern: x.pattern, ...scope }));
  root.querySelectorAll('[data-hire]').forEach(b => b.addEventListener('click', async () => {
    const a = team.analysts[+b.dataset.hire]; b.disabled = true;
    try { await post('/api/hire', { name: a.name, on: !a.hired }); rerender(); } catch (e) { b.textContent = e.message; }
  }));
}
