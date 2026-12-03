// 04 Threat Explorer: pick a host, explore its destinations, services, related hosts and episodes. Nodes are clickable.
import { get } from '../api.js';
import { card, esc, num, table, bindRows, link, time, bindTips, kv, hostLink } from '../components.js';
import { go, href } from '../router.js';

let state = null;
export async function render(route, meta) {
  const src = route.params.source || 'live', p = route.params;
  if (!meta.cases) return `<div class="err">This source has configuration-level metrics only. ${link('research', {}, 'Open Research Analytics →')}</div>`;
  const list = await get('/api/hosts', { source: src, q: p.q || '', limit: 60 });
  const hostId = p.host || list.hosts[0]?.host;
  const h = hostId ? await get('/api/hosts/' + encodeURIComponent(hostId), { source: src }) : null;
  state = { list, h };
  const side = `<section class="card"><form id="hq" class="filters"><input name="q" value="${esc(p.q || '')}" placeholder="Find a host" size="18"><button>Search</button></form>
    <p class="small muted">Counts include every day in this source${meta.kind === 'research' ? ' (Monday calibration included)' : ''}.</p><table><tr><th>Host</th><th class="r">Sent</th><th class="r">Attacks</th></tr>${list.hosts.map(x => `<tr class="${x.host === hostId ? 'sel' : ''}"><td>${x.host === hostId ? `<b>${esc(x.host)}</b>` : link('explorer', { host: x.host, q: p.q }, esc(x.host))}</td><td class="r">${num(x.escalated)}</td><td class="r">${num(x.malicious)}</td></tr>`).join('')}</table></section>`;
  if (!h) return `<div class="grid g-side">${side}<div class="empty">No hosts.</div></div>`;
  const t = h.totals;
  const head = card(`Host ${esc(h.host)}`, kv({ Cases: link('alerts', { host: h.host }, num(t.total)), 'Sent to analysts': link('alerts', { host: h.host, status: 'escalated' }, num(t.escalated)),
      'Attack cases (label)': link('alerts', { host: h.host, truth: 'malicious' }, num(t.malicious)), 'First seen': time(t.first), 'Last seen': time(t.last),
      'Episodes': `${num(h.episodes_total)} <span class="small muted">(consecutive escalated or attack windows ≤ 10 min apart)</span>` }));
  const graph = card('Relationships', radial(h), '<span class="small muted">Click a node · size = cases · red ring = attack traffic</span>');
  const dst = card('Destinations', table([{ h: 'Destination', f: x => esc(x.dst) }, { h: 'Cases', f: x => num(x.n), cls: 'r' }, { h: 'Sent', f: x => num(x.escalated), cls: 'r' }, { h: 'Attack', f: x => num(x.malicious), cls: 'r' },
      { h: '', f: x => link('alerts', { host: h.host, q: x.dst }, 'cases →') }], h.destinations));
  const svc = card('Services', table([{ h: 'Service', f: x => esc(x.service) }, { h: 'Cases', f: x => num(x.n), cls: 'r' }, { h: 'Sent', f: x => num(x.escalated), cls: 'r' }], h.services));
  const rel = card('Hosts sharing destinations', table([{ h: 'Host', f: x => hostLink(x.host) }, { h: 'Shared destinations', f: x => num(x.shared_destinations), cls: 'r' }, { h: 'Sent', f: x => num(x.escalated), cls: 'r' }], h.related_hosts));
  const inb = h.inbound.length ? card('Hosts sending to this host', table([{ h: 'Host', f: x => hostLink(x.host) }, { h: 'Cases', f: x => num(x.n), cls: 'r' }, { h: 'Sent', f: x => num(x.escalated), cls: 'r' }], h.inbound)) : '';
  const eps = card('Episodes', table([{ h: 'Start', f: e => time(e.start) }, { h: 'End', f: e => time(e.end) }, { h: 'Cases', f: e => num(e.cases), cls: 'r' },
      { h: 'Sent', f: e => num(e.escalated), cls: 'r' }, { h: 'Attack cases', f: e => num(e.malicious), cls: 'r' }, { h: 'Attack', f: e => esc(e.attack || '') }], h.episodes, true),
      '<span class="small muted">Click to open the first case</span>');
  return `<div class="grid g-side">${side}<div class="grid">${head}${graph}<div class="grid g2">${dst}${rel}</div>${svc}${inb}${eps}</div></div>`;
}

function radial(h) {
  const W = 760, H = 360, cx = W / 2, cy = H / 2, R = 140; const nodes = h.destinations.slice(0, 12);
  const max = Math.max(1, ...nodes.map(n => n.n)); const known = new Set(state.list.hosts.map(x => x.host));
  let g = ''; nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / nodes.length - Math.PI / 2, x = cx + R * Math.cos(a), y = cy + R * Math.sin(a), r = 5 + 9 * Math.sqrt(n.n / max);
    const tip = `${n.dst}: ${n.n} cases from ${h.host} · ${n.escalated} sent to analysts · ${n.malicious} attack cases${known.has(n.dst) ? ' · click to explore this host' : ' · click to list cases'}`;
    g += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--grid)" stroke-width="${1 + 3 * n.n / max}"/>
      <g class="node" tabindex="0" data-tip="${esc(tip)}" data-dst="${esc(n.dst)}" data-known="${known.has(n.dst) ? 1 : 0}"><circle class="hit" cx="${x}" cy="${y}" r="${r + 8}"/>
      <circle class="dot" cx="${x}" cy="${y}" r="${r}" fill="var(--series-1)" stroke="${n.malicious ? 'var(--critical)' : 'var(--surface)'}" stroke-width="${n.malicious ? 3 : 2}"/>
      <text x="${x}" y="${y + r + 13}" text-anchor="middle">${esc(n.dst)}</text></g>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Destinations of ${esc(h.host)}">${g}
    <circle cx="${cx}" cy="${cy}" r="16" fill="var(--series-2)" stroke="var(--surface)" stroke-width="2"/><text class="lbl" x="${cx}" y="${cy + 32}" text-anchor="middle">${esc(h.host)}</text></svg>`;
}

export function mount(root, route) {
  bindTips(root);
  root.querySelector('#hq')?.addEventListener('submit', e => { e.preventDefault(); go('explorer', { q: new FormData(e.target).get('q') }); });
  root.querySelectorAll('.node').forEach(n => {
    const open = () => n.dataset.known === '1' ? go('explorer', { host: n.dataset.dst }) : go('alerts', { host: state.h.host, q: n.dataset.dst });
    n.addEventListener('click', open); n.addEventListener('keydown', e => e.key === 'Enter' && open());
  });
  if (state?.h) bindRows(root, state.h.episodes, e => go('case', {}, e.first_case));
}
