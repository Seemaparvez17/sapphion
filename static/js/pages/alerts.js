// 02 Alert Center: searchable, filterable, paginated case list. All filters live in the URL.
import { get } from '../api.js';
import { esc, num, time, table, bindRows, pager, hostLink, agentsMini, risk, reason, outcome, PATTERN, link, DAY } from '../components.js';
import { go, href } from '../router.js';

const OPTS = {
  status: [['', 'Any status'], ['escalated', 'Sent to analysts'], ['auto-closed', 'Auto-closed'], ['disagree', 'Agents disagree'], ['recorded', 'Recorded (not sent)']],
  outcome: [['', 'Any outcome'], ['tp', 'Attack, sent to analysts'], ['fp', 'False alarm sent'], ['fn', 'Attack missed'], ['tn', 'Benign, auto-closed']],
  truth: [['', 'Any label'], ['malicious', 'Malicious'], ['benign', 'Benign']],
  agent: [['', 'Any agent'], ['triage', 'Triage said malicious'], ['watchdog', 'Watchdog said malicious'], ['peer', 'Peer said malicious'], ['none', 'No agent said malicious']],
  pattern: [['', 'Any combination'], ...Object.entries(PATTERN)],
  sort: [['-time', 'Newest first'], ['time', 'Oldest first'], ['-risk', 'Highest risk'], ['risk', 'Lowest risk']],
  page_size: [['25', '25 / page'], ['50', '50 / page'], ['100', '100 / page']],
};
let last = null;

export async function render(route, meta) {
  if (!meta.cases) return `<div class="err">This source has configuration-level metrics only. ${link('research', {}, 'Open Research Analytics →')}</div>`;
  const p = route.params; const research = meta.kind === 'research';
  const data = await get('/api/cases', p); last = data;
  const sel = (k, label) => `<label>${label}<select name="${k}">${OPTS[k].map(([v, t]) => `<option value="${esc(v)}" ${String(p[k] ?? '') === v ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>`;
  const days = research ? `<label>Day<select name="day"><option value="">Any day</option>${Object.keys(DAY).map(d => `<option ${p.day === d ? 'selected' : ''} value="${d}">${d[0].toUpperCase() + d.slice(1)}${d === 'monday' ? ' (calibration)' : ''}</option>`).join('')}</select></label>
     <label>Days<select name="test_days"><option value="">All days</option><option value="1" ${p.test_days === '1' ? 'selected' : ''}>Test days only (Tue-Fri)</option></select></label>` : '';
  const filters = `<form class="filters card" id="filters">
    <label>Search<input name="q" value="${esc(p.q || '')}" placeholder="host, destination, attack, reason" size="26"></label>
    ${sel('status', 'Status')}${sel('outcome', 'Outcome')}${sel('agent', 'Agent')}${sel('pattern', 'Agents saying malicious')}${days}
    <label>Host<input name="host" value="${esc(p.host || '')}" size="14"></label>${research ? `<label>Attack<input name="attack" value="${esc(p.attack || '')}" size="16"></label>` : ''}
    ${sel('sort', 'Sort')}${sel('page_size', 'Rows')}<button class="primary">Apply</button> <a href="${href('alerts', {})}">Clear</a></form>`;
  const cols = [
    { h: 'Case', f: c => link('case', {}, '#' + c.id, c.id) },
    { h: research ? 'Window' : 'Time', f: c => esc(time(c.ts)) },
    { h: 'Host', f: c => hostLink(c.host) }, { h: 'Destination', f: c => esc(c.dst) },
    { h: 'Risk', f: c => risk(c.risk), cls: 'r' }, { h: 'Agents (T W P)', f: agentsMini },
    { h: 'Escalation reason', f: c => reason(c.route) },
    { h: research ? 'Label' : 'Label (synthetic)', f: c => c.truth === 'malicious' ? `<b>${esc(c.attack || 'malicious')}</b>` : '<span class="muted">benign</span>' },
    { h: 'Outcome', f: c => outcome(c.outcome) },
  ];
  return filters + `<section class="card"><div class="card-h"><h2>${num(data.total)} cases</h2><span class="small muted">Click a row to open the investigation · T/W/P = triage, watchdog, peer (filled = said malicious)</span></div>
    ${table(cols, data.cases, true)}${pager(data, n => href('alerts', { ...p, page: n }))}</section>`;
}

export function mount(root, route) {
  if (last) bindRows(root, last.cases, c => go('case', {}, c.id));
  root.querySelector('#filters')?.addEventListener('submit', e => {
    e.preventDefault(); const f = Object.fromEntries(new FormData(e.target));
    go('alerts', { ...f, page: 1 });
  });
}
