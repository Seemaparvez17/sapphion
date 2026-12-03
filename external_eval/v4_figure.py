"""Phase 1 record: v3 vs v4 variants (DEVELOPMENT results on CIC-IDS2017). Standard library only -> v4_tradeoff.html"""
import json
from pathlib import Path
HERE = Path(__file__).resolve().parent
run = [json.loads(l) for l in open(HERE / "v4_dev_runs.jsonl")][0]["results"]   # run #1 = the only v4 development run
ORDER = ["v3 (all off)", "V4-A role baselines", "V4-B persistent memory", "V4-C weighted disagreement", "V4 full (A+B+C)"]
SHORT = {"v3 (all off)": "v3", "V4-A role baselines": "A · role baselines", "V4-B persistent memory": "B · persistent memory",
         "V4-C weighted disagreement": "C · weighted disagreement", "V4 full (A+B+C)": "v4 full (A+B+C)"}
pts = [dict(name=n, short=SHORT[n], **run[n]) for n in ORDER]

def panel(title, xkey, ykey, xlab, ylab, ymax, xmax, ytot):
    W, H, l, r, t, b = 520, 360, 62, 24, 20, 48
    X = lambda v: l + (W - l - r) * v / xmax; Y = lambda v: H - b - (H - t - b) * v / ymax
    g = []
    for i in range(6):  # recessive grid
        yv = ymax * i / 5; g.append(f'<line x1="{l}" x2="{W-r}" y1="{Y(yv):.1f}" y2="{Y(yv):.1f}" class="grid"/><text x="{l-8}" y="{Y(yv)+4:.1f}" class="tick" text-anchor="end">{yv:.0f}</text>')
        xv = xmax * i / 5; g.append(f'<text x="{X(xv):.1f}" y="{H-b+18}" class="tick" text-anchor="middle">{xv:,.0f}</text>')
    g.append(f'<line x1="{l}" x2="{W-r}" y1="{H-b}" y2="{H-b}" class="axis"/>')
    g.append(f'<text x="{(l+W-r)/2}" y="{H-8}" class="lab" text-anchor="middle">{xlab}</text>')
    g.append(f'<text transform="translate(16 {(t+H-b)/2}) rotate(-90)" class="lab" text-anchor="middle">{ylab}</text>')
    g.append(f'<text x="{l+8}" y="{t+14}" class="hint">↖ better: more caught, less analyst load</text>')
    path = " ".join(f"{'M' if i == 0 else 'L'}{X(p[xkey]):.1f},{Y(p[ykey]):.1f}" for i, p in enumerate([pts[0], pts[3], pts[4]]))
    for p in pts:
        x, y = X(p[xkey]), Y(p[ykey]); k = ORDER.index(p["name"]) + 1
        below = (xkey == "fp" and k == 2) or (xkey == "escalated" and k in (2, 5))   # keep close neighbours' numbers apart
        tip = f"{k}. {p['name']}: {p[ykey]} of {ytot} caught · {p[xkey]:,} {xlab.lower()} · precision {100*p['precision']:.1f}%"
        g.append(f'<g class="pt" tabindex="0" data-tip="{tip}"><circle cx="{x:.1f}" cy="{y:.1f}" r="14" class="hit"/>'
                 f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{6 if k in (1, 5) else 5}" class="dot"/>'
                 f'<text x="{x:.1f}" y="{y + (20 if below else -11):.1f}" class="dl" text-anchor="middle">{k}</text></g>')
    return f'<figure><figcaption>{title}</figcaption><svg viewBox="0 0 {W} {H}" role="img" aria-label="{title}">{"".join(g)}</svg></figure>'

rows = "".join(f"<tr><td>{p['name']}</td><td>{p['tp']}/{p['tp']+p['fn']}</td><td>{100*p['recall']:.1f}%</td><td>{p['fp']:,}</td><td>{p['escalated']:,}</td>"
               f"<td>{100*p['precision']:.1f}%</td><td>{p['episodes_hit']}/{p['episodes']}</td><td>{p['recorded_malicious']}</td></tr>" for p in pts)
html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SOC Copilot v3 vs v4 - development trade-off</title>
<style>
:root{{--surface:#ffffff;--text:#191919;--text2:#666666;--grid:#e6e6e6;--series:#257de0;--warn-bg:#fff4dc}}
@media (prefers-color-scheme:dark){{:root{{--surface:#191919;--text:#efefef;--text2:#9c9c9c;--grid:#333333;--series:#338ced;--warn-bg:#3a2f12}}}}
body{{background:var(--surface);color:var(--text);font:14px/1.45 -apple-system,system-ui,sans-serif;margin:28px auto;max-width:1120px;padding:0 20px}}
.banner{{background:var(--warn-bg);border-radius:8px;padding:10px 14px;margin:12px 0 18px}}
.wrap{{display:flex;flex-wrap:wrap;gap:24px}} figure{{margin:0;flex:1 1 480px}} figcaption{{font-weight:600;margin-bottom:6px}}
svg{{width:100%;height:auto;overflow:visible}} .grid{{stroke:var(--grid);stroke-width:1}} .axis{{stroke:var(--text2);stroke-width:1}}
.tick,.hint{{fill:var(--text2);font-size:11px}} .lab{{fill:var(--text2);font-size:12px}} .dl{{fill:var(--text);font-size:12px}}
.dot{{fill:var(--series);stroke:var(--surface);stroke-width:2}} .dot.key{{stroke-width:2.5}} .hit{{fill:transparent}}
.pt:hover .dot,.pt:focus .dot{{r:8}} .pt{{cursor:default;outline:none}}
#tip{{position:fixed;pointer-events:none;background:var(--text);color:var(--surface);padding:6px 9px;border-radius:6px;font-size:12px;display:none;max-width:320px}}
table{{border-collapse:collapse;margin-top:8px;font-variant-numeric:tabular-nums}} td,th{{padding:4px 10px;border-bottom:1px solid var(--grid);text-align:right}} td:first-child,th:first-child{{text-align:left}}
.muted{{color:var(--text2)}} .key{{margin:6px 0 0}}
</style></head><body>
<h2>SOC Copilot: attacks caught vs. analyst workload (v3 and v4 variants)</h2>
<div class="banner"><b>Development results, not validation.</b> CIC-IDS2017 (improved) was used to diagnose v3's failures and to design v4, so these numbers cannot show generalization. Tuesday-Friday, 5,786 cases (source host x 5-minute window), 149 attack cases in 25 episodes from 7 source hosts. Development run #1 only.</div>
<div class="wrap">
{panel("Attack cases caught vs. false alarms sent to analysts", "fp", "tp", "False-alarm cases sent to analysts", "Attack cases caught (of 149)", 150, 1600, 149)}
{panel("Attack episodes caught vs. total analyst workload", "escalated", "episodes_hit", "Cases sent to analysts (all)", "Attack episodes caught (of 25)", 25, 1600, 25)}
</div>
<p class="key">{' &nbsp;·&nbsp; '.join(f'<b>{i+1}</b> {SHORT[n]}' for i, n in enumerate(ORDER))}</p>
<p class="muted"><b>Case level (left):</b> every variant moves down and left along roughly the same line - fewer analyst cases, fewer attack cases caught; precision stays at 6.0-7.3% (base rate 2.6%). <b>Episode level (right):</b> C (weighted disagreement) and B keep v3's 21 of 25 episodes with 402 and 90 fewer cases sent; C's lost attack cases were mostly extra windows of episodes that were already caught. A and the full v4 lose 2 episodes. This suggests the useful unit is the episode, not the window - the starting point for v5. Single development run; differences of 1-2 episodes are within noise.</p>
<h3>Table view</h3>
<table><tr><th>Configuration</th><th>Attack cases caught</th><th>Recall</th><th>False alarms sent</th><th>All cases sent</th><th>Precision</th><th>Episodes caught</th><th>Attacks left in "Recorded"</th></tr>{rows}</table>
<p class="muted">Source: v4_dev_runs.jsonl run #1 (commit {[json.loads(l) for l in open(HERE / "v4_dev_runs.jsonl")][0]["commit"][:7]}). Cases are not independent (7 attacking hosts); see the audit and peer-agent statistics.</p>
<div id="tip"></div>
<script>
const tip=document.getElementById('tip');
document.querySelectorAll('.pt').forEach(p=>{{
  const show=e=>{{tip.textContent=p.dataset.tip;tip.style.display='block';const r=p.getBoundingClientRect();
    tip.style.left=Math.min(innerWidth-330,(e.clientX??r.x)+14)+'px';tip.style.top=((e.clientY??r.y)+14)+'px'}};
  p.addEventListener('mousemove',show);p.addEventListener('focus',show);
  p.addEventListener('mouseleave',()=>tip.style.display='none');p.addEventListener('blur',()=>tip.style.display='none');}});
</script></body></html>"""
(HERE / "v4_tradeoff.html").write_text(html); print("wrote v4_tradeoff.html")
