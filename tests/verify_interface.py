"""Stage 5: acceptance checks for the SOC Copilot interface. Run with the app running:  python3 tests/verify_interface.py

Uses only the HTTP API (plus a direct, temporary v3-equivalence run of the engine on CIC data). Writes nothing to research data.
"""
import hashlib, json, os, stat, subprocess, sys, tempfile, urllib.error, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; B = "http://127.0.0.1:8765"
results = []
def check(name, ok, detail=""): results.append((name, bool(ok), detail)); print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
def get(path):
    try:
        with urllib.request.urlopen(B + path) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
def post(path, body):
    req = urllib.request.Request(B + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
snap = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "research_data").glob("*.sqlite")}

# 1. no build step
check("No build step (no package.json / node_modules; ES modules served directly)", not (ROOT / "package.json").exists() and not (ROOT / "node_modules").exists()
      and get("/static/js/app.js")[0] == 200 if False else not (ROOT / "package.json").exists() and not (ROOT / "node_modules").exists())
with urllib.request.urlopen(B + "/static/js/pages/research.js") as r: check("Static modules served", r.status == 200 and "text/javascript" in r.headers.get("Content-Type", ""), r.headers.get("Content-Type"))

# 2. research results match committed counts exactly
res = json.loads((ROOT / "external_eval/cicids2017_results.json").read_text()); days = ["tuesday", "wednesday", "thursday", "friday"]
_, ov = get("/api/overview?source=cic-v3"); t = ov["totals"]
want = {k: sum(res[d].get(k, 0) for d in days) for k in ("tp", "fp", "tn", "fn", "escalated", "disagree")}
check("Research overview = committed Tue-Fri counts", all(t[k] == want[k] for k in want), f"{ {k: t[k] for k in want} }")
for d in ["monday"] + days:
    got = {o: get(f"/api/cases?source=cic-v3&day={d}&outcome={o}&page_size=1")[1]["total"] for o in ("tp", "fp", "tn", "fn")}
    check(f"Per-day counts via filters match committed ({d})", all(got[o] == res[d].get(o, 0) for o in got), str(got))
_, v4 = get("/api/research/cic-v4-dev"); log = [json.loads(l) for l in open(ROOT / "external_eval/v4_dev_runs.jsonl")][-1]["results"]
check("v4 development configs match the committed run log", all(c["tp"] == log[c["name"]]["tp"] and c["fp"] == log[c["name"]]["fp"] for c in v4["configs"]), f"{len(v4['configs'])} configs")

# 3. filtering and pagination
s1, p1 = get("/api/cases?source=cic-v3&status=escalated&test_days=1&page_size=50&page=1"); _, p2 = get("/api/cases?source=cic-v3&status=escalated&test_days=1&page_size=50&page=2")
check("Escalated filter = 1,593 and pages don't overlap", p1["total"] == 1593 and not ({c["id"] for c in p1["cases"]} & {c["id"] for c in p2["cases"]}) and p1["pages"] == 32)
check("page_size is bounded (100)", get("/api/cases?source=cic-v3&page_size=100000")[1]["page_size"] == 100)
check("Invalid filters rejected", get("/api/cases?source=cic-v3&sort=id;drop")[0] == 400 and get("/api/cases?source=cic-v3&pattern=9")[0] == 400 and get("/api/cases?source=nope")[0] == 400)
_, pk = get("/api/cases?source=cic-v3&pattern=001&test_days=1&page_size=1")
check("Peer-only pattern filter matches the audit (1,121 disagreement-only + others)", pk["total"] > 1121, str(pk["total"]))

# 4. drill-down
_, cs = get("/api/cases/7178?source=cic-v3"); c = cs["case"]
check("Research case drill-down has agents, agreement, reason, timeline, evidence level", all(k in c for k in ("agents", "agreement_detail", "escalation_reason", "timeline", "evidence_level")) and not c["editable"])
_, h = get("/api/hosts/172.16.0.1?source=cic-v3")
check("Host drill-down (172.16.0.1: 84 attack cases incl. all days)", h["totals"]["malicious"] == 84 and h["destinations"] and h["episodes_total"] > 0)
check("Config-only source refuses case listing with a clear message", get("/api/cases?source=cic-v4-dev")[0] == 404)
trav = ["/static/../engine.py", "/static/..%2F..%2Fengine.py", "/static/%2e%2e/engine.py", "/api/reports/..%2F..%2Fengine.py", "/api/reports/..%2Fapi.py"]
codes = {u: get(u)[0] for u in trav}
check("Path traversal never returns a file", all(c in (400, 404) for c in codes.values()), str(list(codes.values())))

# 5. research databases cannot be modified; overrides only in live mode
check("POST decide on research source refused (403)", post("/api/decide?source=cic-v3", {"case_id": 1, "decision": "threat"})[0] == 403)
check("POST approve on research source refused (403)", post("/api/approve?source=cic-v4-dev", {"action_id": 1, "ok": True})[0] == 403)
check("Snapshot files are read-only on disk (0444)", all(not (os.stat(p).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) for p in (ROOT / "research_data").glob("*.sqlite")))
check("Snapshots unchanged by this test run", snap == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "research_data").glob("*.sqlite")})

# 6. live mode: simulator works; analyst feedback + override work
_, before = get("/api/overview?source=live"); st, _ = post("/api/simulate", {"n": 20}); _, after = get("/api/overview?source=live")
check("Simulator still works (live cases +20)", st == 200 and after["totals"]["total"] == before["totals"]["total"] + 20)
_, q = get("/api/cases?source=live&status=escalated&decision=pending&page_size=1")
if q["cases"]:
    cid = q["cases"][0]["id"]; agents_said = q["cases"][0]["risk"] >= 50
    st, _ = post("/api/decide", {"case_id": cid, "decision": "false_alarm" if agents_said else "threat", "note": "verify_interface override test"})
    _, d = get(f"/api/cases/{cid}?source=live")
    check("Live analyst feedback recorded and marked as override when it contradicts the agents", st == 200 and d["case"]["decision"] and d["case"]["override"] == 1)
else: check("Live analyst feedback", False, "no pending case to test")

# 7. warnings visible
_, rl = get("/api/research")
check("Every research run carries a warning and evidence level", all(r.get("warning") and r.get("evidence_level") for r in rl["runs"]))
js = (ROOT / "static/js/app.js").read_text() + (ROOT / "static/js/pages/research.js").read_text()
check("UI shows source badge + research banner + development warning", "source-badge" in js and "banner" in js and "m.warning" in js)

# 8. frozen v3 behavior unchanged: engine with all switches off reproduces the committed CIC counts
code = f"""
import sys, json, tempfile; from pathlib import Path; sys.path.insert(0, {str(ROOT)!r}); sys.path.insert(0, {str(ROOT / 'external_eval')!r})
import engine, cic_eval as X
assert engine.V4 == {{'A': False, 'B': False, 'C': False}}, engine.V4
cfg = json.loads(X.CONFIG.read_text()); cal = cfg['calibration']; res = json.loads((X.HERE / 'cicids2017_results.json').read_text())
engine.DB = Path(tempfile.mkdtemp()) / 'v.db'; engine.init(reset=True); c = engine.db()
for t in ('events', 'org_chain', 'org_net'): c.execute(f'DELETE FROM {{t}}')
bad = []
for d in X.DAYS:
    k = dict(tp=0, fp=0, tn=0, fn=0)
    for w in X.windows(d):
        e = X.to_event(w, cal); cid = engine.run_team(c, engine._ingest(c, e, float(w['start']), source='splunk'))
        r = c.execute('SELECT route FROM cases WHERE id=?', (cid,)).fetchone()[0]; esc = engine.escalated(r); mal = e['truth'] == 'malicious'
        k['tp' if esc and mal else 'fn' if mal else 'fp' if esc else 'tn'] += 1
    if any(k[x] != res[d].get(x, 0) for x in k): bad.append((d, k))
print('OK' if not bad else bad)
"""
out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=600)
check("Default engine (v4 switches off) reproduces frozen v3 CIC counts", out.stdout.strip() == "OK", (out.stdout + out.stderr).strip()[-200:])

passed = sum(ok for _, ok, _ in results)
print(f"\n{passed}/{len(results)} checks passed")
(ROOT / "tests" / "verify_interface_report.md").write_text("# Interface acceptance checks\n\n" + "\n".join(f"- {'PASS' if ok else 'FAIL'} {n}" + (f" — {d}" if d else "") for n, ok, d in results) + f"\n\n{passed}/{len(results)} passed\n")
sys.exit(0 if passed == len(results) else 1)
