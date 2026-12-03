"""Build read-only research snapshot databases from COMMITTED evaluation artifacts. Never runs the detection engine.

    python3 research_data/build_snapshots.py

cic_v3.sqlite      <- external_eval/cicids2017_cases.csv (frozen v3 run, re-verified by the audit) + results.json + config.json
cic_v4_dev.sqlite  <- external_eval/v4_dev_runs.jsonl (configuration-level metrics; no per-case rows exist)
Deterministic: same inputs -> same rows. Aborts if any count differs from the committed results.
"""
import csv, hashlib, json, os, sqlite3, stat, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; EV = ROOT / "external_eval"; OUT = ROOT / "research_data"
BUILDER = "build_snapshots.py v1"

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def git_last(p): return subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H", "--", str(p)], capture_output=True, text=True).stdout.strip()
def fresh(path):
    if path.exists(): os.chmod(path, stat.S_IWUSR | stat.S_IRUSR); path.unlink()
    c = sqlite3.connect(path); c.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)"); return c
def seal(c, path):
    c.commit(); c.execute("VACUUM"); c.close(); os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)  # 0444: read-only on disk too
def meta(c, **kv): c.executemany("INSERT INTO meta VALUES(?,?)", [(k, v if isinstance(v, str) else json.dumps(v)) for k, v in kv.items()])

CASE_COLS = ("id INTEGER PRIMARY KEY, ts REAL, day TEXT, host TEXT, dst TEXT, risk REAL, confidence REAL, route TEXT, escalated INT, truth TEXT, "
             "attack TEXT, tri INT, wd INT, peer INT, peer_findings TEXT, wd_hits TEXT, explanation TEXT, technique TEXT, feed TEXT, service TEXT, "
             "auto_actions INT, analyst TEXT, decision TEXT, override INT, outcome TEXT, dst_internal INT, host_first_net INT, org_first_net_ever INT, "
             "hosts_seen_on_net INT, distinct_dst INT")

def build_v3():
    src = EV / "cicids2017_cases.csv"; cfg = json.loads((EV / "cicids2017_config.json").read_text()); res = json.loads((EV / "cicids2017_results.json").read_text())
    rows = list(csv.DictReader(open(src))); B = lambda v: 1 if v == "True" else 0
    out = []
    for i, r in enumerate(rows, 1):
        esc = 0 if r["route"] == "auto-closed" else 1; mal = r["truth"] == "malicious"
        out.append((i, float(r["start"]), r["day"], r["src"], r["dst"], float(r["risk"]), None, r["route"], esc, r["truth"], r["attack"], B(r["tri"]), B(r["wd"]), B(r["peer"]),
                    r["peer_findings"], r["wd_hits"], None, None, "CIC-IDS2017 flows (5-min host window)", f"{r['proto']}/{r['dst_port']}", int(r["auto_actions"]),
                    None, None, None, ("tp" if mal else "fp") if esc else ("fn" if mal else "tn"), B(r["dst_internal"]), B(r["host_first_net"]),
                    B(r["org_first_net_ever"]), int(r["hosts_seen_on_net"]), int(r["distinct_dst"])))
    for d in res:  # gate: must equal the committed results exactly
        D = [o for o in out if o[2] == d]
        got = {k: sum(o[24] == k for o in D) for k in ("tp", "fp", "tn", "fn")}; got["escalated"] = sum(o[8] for o in D)
        got["disagree"] = sum(o[7].endswith("agents disagree") for o in D); got["windows"] = len(D)
        want = {k: res[d].get(k, 0) for k in got}
        if got != want: sys.exit(f"ABORT cic_v3 {d}: committed {want} vs snapshot {got}")
    p = OUT / "cic_v3.sqlite"; c = fresh(p); c.execute(f"CREATE TABLE cases({CASE_COLS})")
    c.executemany(f"INSERT INTO cases VALUES({','.join('?' * 30)})", out)
    c.execute("CREATE INDEX i_host ON cases(host)"); c.execute("CREATE INDEX i_day ON cases(day)")
    meta(c, run_id="cic-v3", label="CIC-IDS2017 · frozen v3 evaluation", kind="frozen external evaluation (limited scope)",
         warning="Frozen v3 evaluation on CIC-IDS2017 (improved). Limited scope: network-level detection only. Monday is calibration, not a test result.",
         engine_tag="v3-frozen", engine_commit=cfg["soc_copilot_engine"]["git_commit"], results_tag="cic-results-v1", audit_tag="cic-audit-v1",
         source_files={"cicids2017_cases.csv": {"sha256": sha(src), "git_commit": git_last(src)}, "cicids2017_results.json": {"sha256": sha(EV / "cicids2017_results.json")}},
         dataset=cfg["dataset"], adapter=cfg["adapter_rules"], calibration=cfg["calibration"], results=res, builder=BUILDER,
         evidence_level="case summary",
         evidence_note="Per case: host, main destination and service, route, risk score, each agent's verdict, peer findings and watchdog signatures. "
                       "Not preserved: explanation text, score breakdown, individual flow records (the source CSV and window rule are checksummed in the config, "
                       "but flows were not extracted into this snapshot).", test_days=["tuesday", "wednesday", "thursday", "friday"])
    seal(c, p); return len(out)

def build_v4():
    src = EV / "v4_dev_runs.jsonl"; runs = [json.loads(l) for l in open(src)]
    p = OUT / "cic_v4_dev.sqlite"; c = fresh(p)
    c.execute("CREATE TABLE configs(run INT, name TEXT, tp INT, fp INT, tn INT, fn INT, escalated INT, recall REAL, precision REAL, fp_rate REAL, monday_escalated INT, "
              "episodes INT, episodes_hit INT, median_delay_min REAL, recorded INT, recorded_malicious INT)")
    c.execute("CREATE TABLE per_day(run INT, name TEXT, day TEXT, tp INT, fp INT, fn INT)"); c.execute("CREATE TABLE routes(run INT, name TEXT, route TEXT, n INT)")
    v3 = json.loads((EV / "cicids2017_results.json").read_text())
    for i, r in enumerate(runs, 1):
        base = r["results"]["v3 (all off)"]["per_day"]
        for d, v in base.items():
            if v != {k: v3[d].get(k, 0) for k in v}: sys.exit(f"ABORT cic_v4_dev run {i}: all-off config differs from frozen v3 on {d}")
        for name, x in r["results"].items():
            c.execute("INSERT INTO configs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (i, name, x["tp"], x["fp"], x["tn"], x["fn"], x["escalated"], x["recall"], x["precision"],
                      x["fp_rate"], x["monday_escalated"], x["episodes"], x["episodes_hit"], x["median_delay_min"], x["recorded"], x["recorded_malicious"]))
            c.executemany("INSERT INTO per_day VALUES(?,?,?,?,?,?)", [(i, name, d, v["tp"], v["fp"], v["fn"]) for d, v in x["per_day"].items()])
            c.executemany("INSERT INTO routes VALUES(?,?,?,?)", [(i, name, k, v) for k, v in x["routes"].items()])
    ps = (EV / "peer_stats.md").read_text()
    meta(c, run_id="cic-v4-dev", label="CIC-IDS2017 · v4 development runs", kind="development (not validation)",
         warning="DEVELOPMENT results, not validation. CIC-IDS2017 was used to diagnose v3 and to design v4, so these numbers cannot show generalization.",
         runs=[{"run": i, "ts": r["ts"], "commit": r["commit"], "params": r["params"]} for i, r in enumerate(runs, 1)],
         source_files={"v4_dev_runs.jsonl": {"sha256": sha(src), "git_commit": git_last(src)}}, tags=["v4-design", "v4-dev-run1", "v4-closed"],
         evidence_level="configuration metrics only",
         evidence_note="The development runner stored per-configuration metrics, not per-case rows. Case-level exploration of v4 is not available without re-running the engine.",
         peer_stats_md=ps, builder=BUILDER)
    seal(c, p); return len(runs)

if __name__ == "__main__":
    print("cic_v3.sqlite:", build_v3(), "cases (counts verified against cicids2017_results.json)")
    print("cic_v4_dev.sqlite:", build_v4(), "development run(s) (v3 baseline verified)")
