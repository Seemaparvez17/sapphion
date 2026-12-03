// 01 Command Center: posture, clickable metrics, trend, top hosts, recent escalations, system status.
import { get, post } from '../api.js';
import { card, tile, num, ratio, esc, table, bindRows, bars, hostLink, caseLink, time, agentsMini, reason, outcome, link, DAY, bindTips, kv, pct } from '../components.js';
import { go, href } from '../router.js';
import { render as rerender } from '../app.js';

let last = null;
export async function render(route, meta) {
  const src = route.params.source || 'live';
  const d = await get('/api/overview', { source: src }); last = d;
  if (!meta.cases) return configsOnly(d);
  const t = d.totals, research = meta.kind === 'research', scope = research ? { test_days: 1 } : {};
  const tiles = [
    tile('Cases handled', num(t.total), 'alerts', { ...scope }, d.scope),
    tile('Sent to analysts', num(t.escalated), 'alerts', { status: 'escalated', ...scope }),
    tile('Auto-closed', num(t.auto_closed), 'alerts', { status: 'auto-closed', ...scope }),
    tile('Agents disagree', num(t.disagree), 'alerts', { status: 'disagree', ...scope }),
    tile('Attacks caught', num(t.tp), 'alerts', { outcome: 'tp', ...scope }, `recall ${ratio(t.tp, t.tp + t.fn)}`),
    tile('Attacks missed', num(t.fn), 'alerts', { outcome: 'fn', ...scope }),
    tile('False alarms sent', num(t.fp), 'alerts', { outcome: 'fp', ...scope }, `precision ${ratio(t.tp, t.tp + t.fp)}`),
    research ? tile('Source hosts', num(t.hosts), 'explorer', {}) : tile('Open for analysts', num(t.open_cases), 'investigations', { decision: 'pending' }),
  ];
  const live = !research ? `
    <section class="card"><div class="card-h"><h2>Live demo controls</h2><span class="muted small">synthetic data only</span></div>
      <div class="filters"><button class="primary" id="ingest">Ingest 20 new events</button><button id="redteam">Run red-team test on agents</button></div>
      <div class="grid g2" style="margin-top:12px">${kv({
        'Awaiting analyst approval': link('investigations', { decision: 'pending' }, num(d.status.pending_approvals)),
        'Low-impact actions done by agents': num(d.status.agent_actions), 'Refused at execution boundary': link('agents', {}, num(d.status.refused)),
        'Agent security events': link('agents', {}, num(d.status.guard_events)), 'Analysts hired': link('agents', {}, num(d.status.analysts_hired)) })}
      <div><h3>Recent activity</h3>${d.activity.length ? d.activity.slice(0, 6).map(a => `<div class="small"><span class="muted">${time(a.ts)}</span> · <b>${esc(a.who)}</b> ${esc(a.what)}</div>`).join('') : '<span class="muted small">No activity yet.</span>'}</div></div>
    </section>` : '';
  const attacks = research && d.attacks ? card('Attack categories (test days)', bars(d.attacks, a => a.attack, a => a.n, null,
      a => link('alerts', { attack: a.attack, test_days: 1 }, `${esc(a.attack)} <span class="muted">${a.caught}/${a.n} caught</span>`))) : '';
  return `<div class="tiles">${tiles.join('')}</div>${live}
    <div class="grid g2">${card(research ? 'Cases per day' : 'Cases per hour', trend(d.trend, research), `<div class="legend"><span><i style="background:var(--series-1)"></i>Sent to analysts</span><span><i style="background:var(--series-2)"></i>Auto-closed</span></div>`)}
      ${card('Hosts with the most escalations', bars(d.top_hosts, h => h.host, h => h.escalated, null, h => hostLink(h.host)))}</div>
    <div class="grid g2">${card('Recent escalations', table([{ h: 'Time', f: c => time(c.ts) }, { h: 'Host', f: c => hostLink(c.host) }, { h: 'Risk', f: c => Math.round(c.risk), cls: 'r' },
        { h: 'Agents', f: agentsMini }, { h: 'Reason', f: c => reason(c.route) }], d.recent, true))}${attacks || card('Outcome', outcomeBox(t))}</div>`;
}

function outcomeBox(t) {
  return kv({ 'Attacks sent to analysts': num(t.tp), 'False alarms sent': num(t.fp), 'Attacks auto-closed (missed)': num(t.fn), 'Benign auto-closed': num(t.tn),
              'Analyst overrides': num(t.overrides) }) + '<p class="small muted">Ground truth is known only because the demo data is synthetic and labeled.</p>';
}

function trend(rows, research) {
  if (!rows.length) return '<div class="empty">No cases yet.</div>';
  const W = 560, H = 200, l = 40, b = 26, t = 8, n = rows.length, bw = Math.max(4, Math.min(48, (W - l - 10) / n - 6));
  const max = Math.max(1, ...rows.map(r => r.total)); const Y = v => H - b - (H - b - t) * v / max;
  let g = [0, 0.5, 1].map(f => `<line class="grid" x1="${l}" x2="${W}" y1="${Y(max * f)}" y2="${Y(max * f)}"/><text x="${l - 6}" y="${Y(max * f) + 4}" text-anchor="end">${Math.round(max * f)}</text>`).join('');
  rows.forEach((r, i) => {
    const x = l + 6 + i * ((W - l - 10) / n); const auto = r.total - r.escalated;
    const lab = research ? (DAY[r.bucket] || r.bucket) : r.bucket.slice(11, 16);
    const tipTxt = `${research ? r.bucket : r.bucket}: ${r.total} cases · ${r.escalated} sent to analysts · ${r.malicious} attack cases`;
    g += `<g data-tip="${esc(tipTxt)}" tabindex="0"><rect class="hit" x="${x - 3}" y="${t}" width="${bw + 6}" height="${H - b - t}"/>
      <rect x="${x}" y="${Y(r.escalated)}" width="${bw}" height="${Math.max(0, H - b - Y(r.escalated) - (auto ? 1 : 0))}" rx="2" fill="var(--series-1)"/>
      <rect x="${x}" y="${Y(r.total)}" width="${bw}" height="${Math.max(0, Y(r.escalated) - Y(r.total) - 2)}" rx="2" fill="var(--series-2)"/>
      ${n <= 14 || i % Math.ceil(n / 12) === 0 ? `<text x="${x + bw / 2}" y="${H - 8}" text-anchor="middle">${esc(lab)}</text>` : ''}</g>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Cases over time">${g}<line class="axis" x1="${l}" x2="${W}" y1="${H - b}" y2="${H - b}"/></svg>`;
}

function configsOnly(d) {
  return `<div class="err">This data source holds configuration-level development metrics only; there are no individual cases to monitor.
    ${link('research', {}, 'Open Research Analytics →')}</div>` + card('Configurations', table([{ h: 'Configuration', f: c => esc(c.name) }, { h: 'Recall', f: c => pct(c.recall), cls: 'r' },
    { h: 'Precision', f: c => pct(c.precision), cls: 'r' }, { h: 'Sent to analysts', f: c => num(c.escalated), cls: 'r' }, { h: 'Episodes', f: c => `${c.episodes_hit}/${c.episodes}`, cls: 'r' }], d.configs));
}

export function mount(root) {
  bindTips(root);
  if (last?.recent) bindRows(root, last.recent, c => go('case', {}, c.id));   // recent escalations open the case
  const act = async (fn, btn) => { btn.disabled = true; try { await fn(); rerender(); } catch (e) { btn.disabled = false; btn.textContent = e.message; } };
  root.querySelector('#ingest')?.addEventListener('click', e => act(() => post('/api/simulate', { n: 20 }), e.target));
  root.querySelector('#redteam')?.addEventListener('click', e => act(() => post('/api/redteam'), e.target));
}
