"""DEVELOPMENT runs of SOC Copilot v4 on CIC-IDS2017 (improved). Not validation: CIC was used to diagnose v3.

    python3 external_eval/cic_dev_v4.py            # runs v3 (all off), A, B, C, A+B+C

Gate: the all-off configuration must reproduce the committed v3 counts exactly, or nothing is reported.
Every run is appended to v4_dev_runs.jsonl so the number of development iterations stays visible.
"""
import collections, json, subprocess, sys, tempfile, time
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent))
import cic_eval as X, engine  # noqa: E402

cfg = json.loads(X.CONFIG.read_text()); cal = cfg["calibration"]; v3 = json.loads((HERE / "cicids2017_results.json").read_text())
CONFIGS = [("v3 (all off)", {}), ("V4-A role baselines", {"A": True}), ("V4-B persistent memory", {"B": True}),
           ("V4-C weighted disagreement", {"C": True}), ("V4 full (A+B+C)", {"A": True, "B": True, "C": True})]
DATA = {d: X.windows(d) for d in X.DAYS}

def run(flags):
    engine.V4.update({"A": False, "B": False, "C": False, **flags})
    engine.DB = Path(tempfile.mkdtemp()) / "dev.db"; engine.init(reset=True); c = engine.db()
    for t in ("events", "org_chain", "org_net"): c.execute(f"DELETE FROM {t}")
    c.commit(); rows = []
    for d in X.DAYS:
        for w in DATA[d]:
            e = X.to_event(w, cal); cid = engine.run_team(c, engine._ingest(c, e, float(w["start"]), source="splunk"))
            x = dict(c.execute("SELECT route, risk, watchdog, peer FROM cases WHERE id=?", (cid,)).fetchone())
            rows.append(dict(day=d, start=w["start"], src=w["src"], mal=e["truth"] == "malicious", attack=w["mal"].most_common(1)[0][0] if w["mal"] else "",
                             route=x["route"], esc=engine.escalated(x["route"]), peer=json.loads(x["peer"])["verdict"] == "malicious"))
        c.commit()
    c.close(); return rows

def episodes(rows):
    eps, last = [], {}
    for k in sorted([r for r in rows if r["mal"]], key=lambda k: (k["src"], k["attack"], k["start"])):
        key = (k["src"], k["attack"])
        if key in last and k["start"] - last[key][-1]["start"] <= 2 * X.WINDOW_S: last[key].append(k)
        else: last[key] = [k]; eps.append(last[key])
    return eps

def summary(rows):
    T = [r for r in rows if r["day"] != "monday"]; M = [r for r in rows if r["day"] == "monday"]
    tp = sum(r["esc"] and r["mal"] for r in T); fp = sum(r["esc"] and not r["mal"] for r in T); fn = sum(not r["esc"] and r["mal"] for r in T); tn = len(T) - tp - fp - fn
    eps = episodes(T); hit = [e for e in eps if any(k["esc"] for k in e)]
    delay = sorted(min(k["start"] for k in e if k["esc"]) - e[0]["start"] for e in hit)
    rec = [r for r in T if r["route"].startswith("recorded")]
    routes = collections.Counter(r["route"] for r in T if r["esc"])
    per_day = {d: dict(tp=sum(r["esc"] and r["mal"] for r in rows if r["day"] == d), fp=sum(r["esc"] and not r["mal"] for r in rows if r["day"] == d),
                       fn=sum(not r["esc"] and r["mal"] for r in rows if r["day"] == d)) for d in X.DAYS}
    per_attack = {}
    for r in T:
        if r["mal"]: per_attack.setdefault(r["attack"], [0, 0]); per_attack[r["attack"]][0] += 1; per_attack[r["attack"]][1] += r["esc"]
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, escalated=tp + fp, recall=tp / (tp + fn), precision=tp / (tp + fp) if tp + fp else 0, fp_rate=fp / (fp + tn),
                monday_escalated=sum(r["esc"] for r in M), episodes=len(eps), episodes_hit=len(hit), median_delay_min=(delay[len(delay)//2] / 60) if delay else None,
                recorded=len(rec), recorded_malicious=sum(r["mal"] for r in rec), routes=dict(routes), per_day=per_day, per_attack=per_attack)

commit = X.git("rev-parse", "HEAD"); dirty = bool(X.git("status", "--porcelain", "--", "engine.py"))
res = {}
for name, flags in CONFIGS:
    t = time.time(); rows = run(flags); res[name] = summary(rows); print(f"{name}: {time.time()-t:.0f}s", {k: res[name][k] for k in ('tp','fp','fn','escalated')}, flush=True)
    if name.startswith("v3"):
        for d in X.DAYS:
            got = res[name]["per_day"][d]; want = {k: v3[d].get(k, 0) for k in got}
            if got != want: sys.exit(f"REGRESSION GATE FAILED on {d}: v3 committed {want} vs all-off {got}. Switches are not v3-equivalent.")
        print("regression gate passed: all-off reproduces frozen v3 exactly")
with open(HERE / "v4_dev_runs.jsonl", "a") as f:
    f.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M"), "commit": commit, "engine_uncommitted_changes": dirty,
                        "params": dict(role_min_peers=engine.ROLE_MIN_PEERS, volume_x=engine.VOLUME_X, record_window_s=engine.RECORD_WINDOW_S, record_repeats=engine.RECORD_REPEATS),
                        "results": {k: {kk: vv for kk, vv in v.items() if kk not in ("per_attack",)} for k, v in res.items()}}) + "\n")
n_runs = sum(1 for _ in open(HERE / "v4_dev_runs.jsonl"))
P = lambda x: f"{100*x:.1f}%"
L = ["# SOC Copilot v4 - DEVELOPMENT results on CIC-IDS2017 (improved)", "",
     "> **Development, not validation.** CIC-IDS2017 was used to diagnose v3's failures, so v4 numbers here cannot show generalization. "
     "v4 needs a new held-out dataset before any claim is made.", "",
     f"Commit `{commit[:7]}`{' (+ uncommitted engine changes)' if dirty else ''} · development run #{n_runs} (all runs: `v4_dev_runs.jsonl`) · "
     f"parameters a priori (V4_DESIGN.md) · Tuesday-Friday, {sum(len(DATA[d]) for d in X.DAYS[1:])} cases · gate: all-off reproduces frozen v3 exactly.", "",
     "| Configuration | Recall | Precision | FP rate | Sent to analysts | FP | FN | Recorded (not sent) | Attacks left in Recorded | Episodes caught | Median delay to escalation | Monday sent (benign) |",
     "|---|---|---|---|---|---|---|---|---|---|---|---|"]
for name, _ in CONFIGS:
    r = res[name]; dl = '-' if r['median_delay_min'] is None else f"{r['median_delay_min']:.0f} min"
    L.append(f"| {name} | {P(r['recall'])} | {P(r['precision'])} | {P(r['fp_rate'])} | {r['escalated']} | {r['fp']} | {r['fn']} | {r['recorded']} | {r['recorded_malicious']} | "
             f"{r['episodes_hit']}/{r['episodes']} | {dl} | {r['monday_escalated']} |")
L += ["", "## Recall by attack (development)", "| Attack | " + " | ".join(n for n, _ in CONFIGS) + " |", "|---|" + "---|" * len(CONFIGS)]
for a in sorted(res[CONFIGS[0][0]]["per_attack"], key=lambda a: -res[CONFIGS[0][0]]["per_attack"][a][0]):
    L.append(f"| {a} ({res[CONFIGS[0][0]]['per_attack'][a][0]}) | " + " | ".join(f"{res[n]['per_attack'].get(a, [0, 0])[1]}" for n, _ in CONFIGS) + " |")
L += ["", "## Why cases were sent to analysts (V4 full)", "| Route | Cases |", "|---|---|"] + [f"| {k} | {v} |" for k, v in sorted(res["V4 full (A+B+C)"]["routes"].items(), key=lambda x: -x[1])]
L += ["", "Scoring: 'Recorded' is not escalated; an attack in Recorded counts as a miss. Episode = consecutive malicious windows of one host and attack (gap <= 10 min)."]
(HERE / "cicids2017_v4_dev.md").write_text("\n".join(L)); print("\n".join(L))
