// 05 Investigations: queue of escalated cases, and the case investigation view (#/case/ID).
import { get, post } from '../api.js';
import { card, esc, num, time, table, bindRows, pager, hostLink, agentsMini, risk, reason, outcome, link, kv, verdict, DAY } from '../components.js';
import { go, href } from '../router.js';
import { render as rerender } from '../app.js';

let last = null;
export async function render(route, meta) {
  if (!meta.cases) return `<div class="err">This source has configuration-level metrics only. ${link('research', {}, 'Open Research Analytics →')}</div>`;
  return route.page === 'case' ? caseView(route, meta) : queue(route, meta);
}

async function queue(route, meta) {
  const p = route.params, research = meta.kind === 'research';
  const q = { ...p, status: 'escalated', sort: p.sort || '-time', page_size: p.page_size || 25 };
  if (!research && p.decision !== 'all') q.decision = p.decision || 'pending';
  const data = await get('/api/cases', q); last = { kind: 'queue', rows: data.cases };
  const tabs = research ? '' : `<div class="tabs">${[['pending', 'Open'], ['threat', 'Decided: real threat'], ['false_alarm', 'Decided: false alarm'], ['all', 'All']].map(([v, t]) =>
      `<a class="${(p.decision || 'pending') === v ? 'on' : ''}" href="${href('investigations', { decision: v })}">${t}</a>`).join('')}</div>`;
  const cols = [{ h: 'Case', f: c => '#' + c.id }, { h: 'Time', f: c => time(c.ts) }, { h: 'Host', f: c => hostLink(c.host) },
    { h: 'Risk', f: c => risk(c.risk), cls: 'r' }, { h: 'Agents', f: agentsMini }, { h: 'Why it was sent', f: c => reason(c.route) },
    research ? { h: 'Outcome', f: c => outcome(c.outcome) } : { h: 'Analyst', f: c => esc(c.analyst || 'Unassigned') },
    research ? { h: 'Label', f: c => esc(c.attack || c.truth) } : { h: 'Feedback', f: c => c.decision ? (c.decision === 'threat' ? 'Real threat' : 'False alarm') + (c.override ? ' <span class="chip">Analyst override</span>' : '') : '<span class="muted">pending</span>' }];
  const note = research ? '<p class="readonly">Read-only research snapshot: cases can be inspected, not decided.</p>' : '';
  return `${tabs}${card(`${num(data.total)} ${research ? 'cases sent to analysts' : 'investigations'}`, note + table(cols, data.cases, true) + pager(data, n => href('investigations', { ...p, page: n })))}`;
}

async function caseView(route, meta) {
  const src = route.params.source || 'live';
  const { case: c } = await get('/api/cases/' + encodeURIComponent(route.id), { source: src }); last = { kind: 'case', c };
  const research = meta.kind === 'research';
  const head = `<section class="card"><div class="card-h"><h1>Case #${esc(c.id)} · ${hostLink(c.host)} → ${esc(c.dst)}</h1>${outcome(c.outcome)}</div>
    ${kv({ When: time(c.ts) + (research ? ` <span class="small muted">(${esc(c.day)}${c.day === 'monday' ? ', calibration day' : ''})</span>` : ''), Risk: `${risk(c.risk)} / 100${c.confidence != null ? ` · confidence ${Math.round(c.confidence * 100)}%` : ''}`,
           'Escalation reason': reason(c.route), Label: c.truth === 'malicious' ? `<b>${esc(c.attack || 'malicious')}</b>` : 'benign',
           Service: esc(c.service || '–'), Feed: esc(c.feed || ''), ...(c.technique ? { Technique: esc(c.technique) } : {}),
           'Evidence available': esc(c.evidence_level) })}
    ${c.explanation ? `<p>${esc(c.explanation)}</p>` : ''}${c.evidence_note ? `<p class="small muted">${esc(c.evidence_note)}</p>` : ''}</section>`;
  const A = c.agents;
  const agentCard = (name, a, body) => `<div class="agent-card ${a.verdict === 'malicious' ? 'mal' : ''}"><div class="card-h"><h3>${esc(name)}</h3>${verdict(a.verdict, a.verdict === 'malicious')}</div>${body}</div>`;
  const triBody = `<div class="small">Risk ${Math.round(A.triage.risk)} · ${esc(A.triage.rule)}</div>` + (A.triage.detail ? `<div>${Object.entries(A.triage.detail).map(([k, v]) => `<span class="chip">${esc(k.replace(/_/g, ' '))} +${esc(v)}</span>`).join('') || '<span class="muted small">no unusual signals</span>'}</div>` : '<div class="small muted">Score breakdown not preserved in this snapshot.</div>');
  const list = xs => xs.length ? `<ul class="small">${xs.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '<div class="small muted">nothing found</div>';
  const agents = card('What each agent found', `<div class="grid g3">${agentCard('Triage', A.triage, triBody)}${agentCard('Watchdog', A.watchdog, list(A.watchdog.hits))}${agentCard('Peer', A.peer, list(A.peer.findings))}</div>
    <p><b>${c.agreement_detail.status === 'agree' ? 'Agents agree.' : 'Agents disagree.'}</b> ${esc(c.agreement_detail.text)}
    ${c.route.endsWith('agents disagree') ? (c.risk < 25 ? ' <span class="chip">Sent to analysts only because of the disagreement (risk below 25)</span>' : ' Risk alone would also have sent it.') : ''}</p>`);
  const tl = card('Timeline: this host, ±1 hour', table([{ h: 'Case', f: x => x.id == c.id ? `<b>#${x.id}</b>` : '#' + x.id }, { h: 'Time', f: x => time(x.ts) }, { h: 'Destination', f: x => esc(x.dst) },
      { h: 'Service', f: x => esc(x.service || '') }, { h: 'Risk', f: x => risk(x.risk), cls: 'r' }, { h: 'Agents', f: x => agentsMini({ tri: x.pattern[0] === '1', wd: x.pattern[1] === '1', peer: x.pattern[2] === '1' }) },
      { h: 'Route', f: x => reason(x.route) }, { h: 'Label', f: x => esc(x.attack || x.truth) }], c.timeline, true), `<span class="small muted">${research ? 'case-level (flows not in snapshot)' : 'events from the live record'}</span>`);
  let extra = '';
  if (!research) {
    const ev = c.evidence || {};
    const evid = ev.baseline_vs_now ? card('Evidence packet', `<table><tr><th></th><th>Baseline</th><th>This event</th></tr>${ev.baseline_vs_now.map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td><b>${esc(r[2])}</b></td></tr>`).join('')}</table>
        ${(c.input_guard || []).length ? `<p class="readonly">Input guard: ${c.input_guard.map(g => esc(g.join(': '))).join('; ')}</p>` : ''}
        <details><summary class="small">Raw ${esc(c.feed)} event</summary><pre>${esc(JSON.stringify(ev.raw, null, 1))}</pre></details>`) : '';
    const acts = card('Response actions', c.actions.length ? `<table><tr><th>Action</th><th>Impact</th><th>Status</th><th>Requested / approved by</th><th></th></tr>${c.actions.map(a => `<tr><td>${esc(a.action.replace(/_/g, ' '))}</td><td>${esc(a.impact)}</td><td>${esc(a.status)}</td><td class="small">${esc(a.requested_by || '')}${a.approved_by ? ' / ' + esc(a.approved_by) : ''}</td>
        <td>${a.status === 'awaiting analyst approval' ? `<button data-approve="${a.id}" class="primary">Approve</button> <button data-reject="${a.id}">Reject</button>` : ''}</td></tr>`).join('')}</table>` : '<div class="empty">No actions proposed.</div>');
    const fb = card('Analyst feedback', c.decision ? `<p>Decision: <b>${c.decision === 'threat' ? 'Real threat' : 'False alarm'}</b>${c.override ? ' <span class="chip">Analyst override: contradicted the agents</span>' : ''}${c.note ? ` · “${esc(c.note)}”` : ''} <span class="muted small">${time(c.decided_ts)}</span></p>`
        : c.escalated ? `<form id="decide" class="filters"><label>Note<input name="note" size="40" maxlength="200" placeholder="optional"></label><button name="d" value="threat" class="primary">Real threat</button><button name="d" value="false_alarm">False alarm</button></form>
          <p class="small muted">If your decision contradicts the agents it is recorded as an analyst override and retrains triage more strongly.</p>` : '<p class="muted">Auto-closed; no analyst decision needed.</p>');
    const audit = card('Audit history', c.audit.length || c.guard.length ? [...c.guard.map(g => `<div class="small"><span class="muted">${time(g.ts)}</span> · <b>${esc(g.layer)}</b> ${esc(g.kind)}: ${esc(g.detail)} → ${esc(g.outcome)}</div>`),
        ...c.audit.map(l => `<div class="small"><span class="muted">${time(l.ts)}</span> · <b>${esc(l.who)}</b> ${esc(l.what)}</div>`)].join('') : '<div class="small muted">No recorded activity on this case yet.</div>');
    extra = `<div class="grid g2">${fb}${acts}</div>${evid}${audit}`;
  } else {
    extra = card('Context recorded for this case', kv({ 'Destination internal': c.context.dst_internal ? 'yes' : 'no', 'Destination network new for this host': c.context.host_first_net ? 'yes' : 'no',
        'Destination network new to the org (ever)': c.context.org_first_net_ever ? 'yes' : 'no', 'Other hosts already on that network': num(c.context.hosts_seen_on_net),
        'Distinct destinations in the window': num(c.context.distinct_dst) }) + '<p class="readonly">Read-only research snapshot: analyst feedback and overrides are disabled.</p>');
  }
  return `<div><a href="javascript:history.back()">← Back</a></div>${head}${agents}${extra}${tl}`;
}

export function mount(root, route) {
  if (!last) return;
  if (last.kind === 'queue') { bindRows(root, last.rows, c => go('case', {}, c.id)); return; }
  bindRows(root, last.c.timeline, x => go('case', {}, x.id));
  const busy = async (fn, el) => { el.disabled = true; try { await fn(); rerender(); } catch (e) { el.disabled = false; alertBox(root, e); } };
  root.querySelectorAll('[data-approve],[data-reject]').forEach(b => b.addEventListener('click', () =>
    busy(() => post('/api/approve', { action_id: +(b.dataset.approve || b.dataset.reject), ok: !!b.dataset.approve }), b)));
  const f = root.querySelector('#decide');
  f?.addEventListener('submit', e => { e.preventDefault(); const d = e.submitter.value;
    busy(() => post('/api/decide', { case_id: last.c.id, decision: d, note: new FormData(f).get('note') }), e.submitter); });
}
function alertBox(root, e) { root.insertAdjacentHTML('afterbegin', `<div class="err">${esc(e.message)}</div>`); }
