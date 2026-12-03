// 06 Research Analytics: frozen v3 evaluation, v4 development runs (charts + table), committed reports. Read-only.
import { get } from '../api.js';
import { card, esc, num, pct, ratio, table, link, kv, markdown, bindTips } from '../components.js';
import { href } from '../router.js';

const TABS = [['v3', 'Frozen v3 evaluation'], ['v4', 'v4 development (closed)'], ['reports', 'Reports & design documents']];
export async function render(route) {
  const tab = route.params.tab || 'v3';
  const tabs = `<div class="tabs">${TABS.map(([k, t]) => `<a class="${k === tab ? 'on' : ''}" href="${href('research', { tab: k })}">${t}</a>`).join('')}</div>`;
  if (tab === 'v4') return tabs + await v4();
  if (tab === 'reports') return tabs + await reports(route.params.report || 'audit');
  return tabs + await v3();
}

async function v3() {
  const { meta: m } = await get('/api/research/cic-v3');
  const R = m.results; const days = ['tuesday', 'wednesday', 'thursday', 'friday'];
  const s = k => days.reduce((a, d) => a + (R[d][k] || 0), 0); const tp = s('tp'), fp = s('fp'), tn = s('tn'), fn = s('fn');
  const go = (o, t) => `<a href="${href('alerts', { source: 'cic-v3', outcome: o, test_days: 1 })}">${t}</a>`;
  const cm = `<table><tr><th></th><th class="r">Attack</th><th class="r">Benign</th></tr>
    <tr><td>Sent to analysts</td><td class="r">${go('tp', num(tp))}</td><td class="r">${go('fp', num(fp))}</td></tr>
    <tr><td>Auto-closed</td><td class="r">${go('fn', num(fn))}</td><td class="r">${go('tn', num(tn))}</td></tr></table>
    <p class="small">Recall ${ratio(tp, tp + fn)} · precision ${ratio(tp, tp + fp)} · false-positive rate ${ratio(fp, fp + tn)} · cases ${num(tp + fp + tn + fn)}. Click a number to open those cases.</p>`;
  const perDay = table([{ h: 'Day', f: d => link('alerts', { source: 'cic-v3', day: d }, esc(d)) }, { h: 'Cases', f: d => num(R[d].windows), cls: 'r' }, { h: 'Attacks caught', f: d => num(R[d].tp || 0), cls: 'r' },
    { h: 'Missed', f: d => num(R[d].fn || 0), cls: 'r' }, { h: 'False alarms sent', f: d => num(R[d].fp || 0), cls: 'r' }, { h: 'Recall', f: d => ratio(R[d].tp || 0, (R[d].tp || 0) + (R[d].fn || 0)), cls: 'r' },
    { h: 'Agents disagree', f: d => num(R[d].disagree || 0), cls: 'r' }], ['monday', ...days]);
  const repro = kv({ 'Engine': `<code>${esc(m.engine_tag)}</code> · ${esc((m.engine_commit || '').slice(0, 7))}`, 'Results / audit tags': `<code>${esc(m.results_tag)}</code> · <code>${esc(m.audit_tag)}</code>`,
    'Dataset': `${esc(m.dataset.name)}<br><span class="small muted">${esc(m.dataset.source_url)}</span>`, 'Unit': `source host × ${esc(m.adapter.window_seconds / 60)}-minute window`,
    'Monday calibration': `${esc(m.calibration.calibration_percentile)}th percentile → scale_failed ${esc(m.calibration.scale_failed)}, scale_mb ${esc(m.calibration.scale_mb)}`,
    'Snapshot source': Object.entries(m.source_files).map(([f, v]) => `${esc(f)} <span class="small muted">sha256 ${esc(v.sha256.slice(0, 12))}…</span>`).join('<br>'),
    'Evidence level': esc(m.evidence_level) });
  return `<div class="grid g2">${card('Confusion matrix (Tuesday-Friday)', cm)}${card('Reproducibility', repro)}</div>${card('By day', perDay + '<p class="small muted">Monday is the calibration day (benign baseline), not a test result.</p>')}
    ${card('Known weaknesses (from the audit)', `<ul>
      <li>70% of escalations were sent only because the peer agent disagreed; their precision was 4.0%. ${link('alerts', { source: 'cic-v3', pattern: '001', test_days: 1 }, 'Open peer-only cases →')}</li>
      <li>The peer agent's volume rule compared every host with one organization median (921 flags, 7.2% precision).</li>
      <li>88% of "new to the organization" findings were destinations the agent had forgotten (≈3.5 h memory).</li>
      <li>Portscan 1/11, XSS 0/4, SQL injection 0/2 caught. 149 attack cases come from only 7 hosts; cases are not independent.</li></ul>
      ${link('research', { tab: 'reports', report: 'audit' }, 'Read the full audit →')}`)}`;
}

async function v4() {
  const d = await get('/api/research/cic-v4-dev'); const m = d.meta; const runs = m.runs || [];
  const cfg = d.configs.filter(c => c.run === runs.length); const short = { 'v3 (all off)': 'v3', 'V4-A role baselines': 'A', 'V4-B persistent memory': 'B', 'V4-C weighted disagreement': 'C', 'V4 full (A+B+C)': 'v4 full' };
  const banner = `<div class="err">${esc(m.warning)} Development run ${runs.length} of ${runs.length} (commit ${esc((runs.at(-1)?.commit || '').slice(0, 7))}).</div>`;
  const charts = `<div class="grid g2">${card('Attack cases caught vs. false alarms sent', scatter(cfg, 'fp', 'tp', 'False-alarm cases sent to analysts', 'Attack cases caught (of 149)', 150, short))}
    ${card('Attack episodes caught vs. analyst workload', scatter(cfg, 'escalated', 'episodes_hit', 'Cases sent to analysts (all)', 'Episodes caught (of 25)', 25, short))}</div>
    <p class="small"><b>Case level:</b> every variant slides down-left along the same trade-off; precision stays 6.0-7.3%. <b>Episode level:</b> C keeps v3's 21/25 episodes with 402 fewer cases sent.
    Single development run; 1-2 episode differences are noise.</p>`;
  const tbl = card('Configuration comparison', table([{ h: 'Configuration', f: c => esc(c.name) }, { h: 'Recall', f: c => pct(c.recall), cls: 'r' }, { h: 'Precision', f: c => pct(c.precision), cls: 'r' },
    { h: 'FP rate', f: c => pct(c.fp_rate), cls: 'r' }, { h: 'Sent to analysts', f: c => num(c.escalated), cls: 'r' }, { h: 'False alarms', f: c => num(c.fp), cls: 'r' }, { h: 'Missed', f: c => num(c.fn), cls: 'r' },
    { h: 'Recorded (not sent)', f: c => num(c.recorded), cls: 'r' }, { h: 'Attacks left in Recorded', f: c => num(c.recorded_malicious), cls: 'r' }, { h: 'Episodes caught', f: c => `${c.episodes_hit}/${c.episodes}`, cls: 'r' }], cfg)
    + `<p class="small muted">Evidence: ${esc(m.evidence_note)}</p>`);
  const routes = card('Why v4 full sent cases to analysts', table([{ h: 'Route', f: r => esc(r.route) }, { h: 'Cases', f: r => num(r.n), cls: 'r' }],
    d.routes.filter(r => r.run === runs.length && r.name === 'V4 full (A+B+C)').sort((a, b) => b.n - a.n)));
  return banner + charts + tbl + `<div class="grid g2">${routes}${card('Peer-agent discrimination', markdown(m.peer_stats_md.split('\n').slice(2).join('\n')))}</div>`;
}

function scatter(rows, xk, yk, xl, yl, ymax, short) {
  const W = 520, H = 340, l = 58, r = 20, t = 18, b = 46, xmax = 1600; const X = v => l + (W - l - r) * v / xmax, Y = v => H - b - (H - t - b) * v / ymax;
  let g = '';
  for (let i = 0; i <= 5; i++) { const yv = ymax * i / 5, xv = xmax * i / 5;
    g += `<line class="grid" x1="${l}" x2="${W - r}" y1="${Y(yv)}" y2="${Y(yv)}"/><text x="${l - 8}" y="${Y(yv) + 4}" text-anchor="end">${Math.round(yv)}</text><text x="${X(xv)}" y="${H - b + 17}" text-anchor="middle">${num(xv)}</text>`; }
  g += `<line class="axis" x1="${l}" x2="${W - r}" y1="${H - b}" y2="${H - b}"/><text x="${(l + W - r) / 2}" y="${H - 6}" text-anchor="middle">${esc(xl)}</text>
    <text transform="translate(14 ${(t + H - b) / 2}) rotate(-90)" text-anchor="middle">${esc(yl)}</text><text x="${l + 8}" y="${t + 12}">↖ better: more caught, less analyst load</text>`;
  const below = xk === 'fp' ? ['A'] : ['A', 'v4 full'];
  rows.forEach(c => { const s = short[c.name] || c.name, x = X(c[xk]), y = Y(c[yk]);
    g += `<g data-tip="${esc(`${c.name}: ${c[yk]} caught · ${num(c[xk])} ${xl.toLowerCase()} · precision ${pct(c.precision)}`)}" tabindex="0"><circle class="hit" cx="${x}" cy="${y}" r="14"/>
      <circle cx="${x}" cy="${y}" r="${s === 'v3' || s === 'v4 full' ? 6 : 5}" fill="var(--series-1)" stroke="var(--surface)" stroke-width="2"/>
      <text class="lbl" x="${x}" y="${y + (below.includes(s) ? 20 : -11)}" text-anchor="middle">${esc(s)}</text></g>`; });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="${esc(yl)} vs ${esc(xl)}">${g}</svg>`;
}

async function reports(name) {
  const list = (await get('/api/research')).reports; const rep = await get('/api/reports/' + encodeURIComponent(name));
  const titles = { audit: 'v3 audit', results: 'v3 results', v4_dev: 'v4 development', v4_design: 'v4 design', v5_design: 'v5 research design', peer_stats: 'Peer statistics', reproduce: 'Reproduce', freeze: 'Freeze record' };
  return `<div class="tabs">${list.map(k => `<a class="${k === name ? 'on' : ''}" href="${href('research', { tab: 'reports', report: k })}">${esc(titles[k] || k)}</a>`).join('')}</div>
    ${card(esc(rep.file), markdown(rep.markdown), '<span class="small muted">committed file, read-only</span>')}`;
}

export function mount(root) { bindTips(root); }
