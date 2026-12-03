"""External validation of frozen SOC Copilot v3 on CIC-IDS2017 (improved, KU Leuven DistriNet CNS2022 release).

    python3 external_eval/cic_eval.py calibrate   # reads monday.csv ONLY; writes thresholds to cicids2017_config.json
    git add/commit the config                     # thresholds are frozen before any test-day file is opened
    python3 external_eval/cic_eval.py test        # runs once: Monday as baseline history, then Tuesday..Friday

Scope (agreed): network-level detection, peer-agent disagreement and analyst escalation only. The dataset has no users,
devices, processes, geography or login outcomes, so identity-based behavioral detection is NOT evaluated here.

Mapping rules were fixed before calibration and before any test-day data was read. They were designed with public knowledge
of which attack families CIC-IDS2017 contains (from its documentation), but without inspecting test-day rows or labels.
"""
import collections, csv, datetime, hashlib, json, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent; ROOT = HERE.parent
sys.path.insert(0, str(ROOT)); import engine  # noqa: E402  (frozen v3 - not modified by this script)
DATA = ROOT.parent / "datasets" / "cicids2017_improved"
CONFIG = HERE / "cicids2017_config.json"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]

# ---- fixed adapter rules (decided before calibration) ----
WINDOW_S = 300            # one SOC Copilot event = all flows started by one source IP in a 5-minute window
CAL_PERCENTILE = 99.5     # Monday percentile mapped onto the frozen watchdog thresholds
WATCHDOG_FAILED = 10      # frozen v3: watchdog brute-force signature fires at failed >= 10
WATCHDOG_MB = 500         # frozen v3: watchdog bulk-transfer signature fires at mb_out > 500
PROTO = {"6": "tcp", "17": "udp", "1": "icmp"}
MAPPING = {
    "user": "Src IP (each source host is an entity with its own behavioral baseline)",
    "device": "Src IP (constant per entity, so the new-device signal never fires - no device data in this dataset)",
    "ip": "most frequent Dst IP in the window (new /16 network for this host / for the whole org)",
    "hour": "hour of the window start (dataset Timestamp)",
    "country": "constant 'US' (no geography in this dataset; new-country and risky-geography signals cannot fire)",
    "failed": "count of flows with zero backward packets (no reply), multiplied by calibrated scale_failed, rounded",
    "mb_out": "sum of 'Total Length of Fwd Packet' / 1e6, multiplied by calibrated scale_mb",
    "process": "'svc:<most frequent Dst Port>' (rare-process-chain = this host using a protocol/port pair it never used)",
    "parent": "protocol name (tcp/udp/icmp)",
    "priv_change": "0 (not observable)", "note": "'' (prompt injection not tested here)", "source": "splunk (flow logs via Splunk)",
    "truth": "malicious if any flow in the window has Label != BENIGN and Attempted Category == -1; 'Attempted' flows count as benign (authors' recommendation)",
}

def windows(day):
    """Stream one day's CSV and aggregate flows into per-source 5-minute windows."""
    W = {}
    with open(DATA / f"{day}.csv", newline="") as f:
        r = csv.reader(f); h = {k.strip(): i for i, k in enumerate(next(r))}
        iS, iD, iP, iPr, iT = h["Src IP"], h["Dst IP"], h["Dst Port"], h["Protocol"], h["Timestamp"]
        iB, iF, iL, iA = h["Total Bwd packets"], h["Total Length of Fwd Packet"], h["Label"], h["Attempted Category"]
        for row in r:
            ts = datetime.datetime.fromisoformat(row[iT]).timestamp(); k = (row[iS], int(ts // WINDOW_S))
            w = W.get(k)
            if w is None:
                w = W[k] = dict(src=row[iS], start=k[1] * WINDOW_S, flows=0, failed=0, fwd=0.0, dst=collections.Counter(),
                                svc=collections.Counter(), mal=collections.Counter())
            w["flows"] += 1; w["failed"] += row[iB] == "0"; w["fwd"] += float(row[iF] or 0)
            w["dst"][row[iD]] += 1; w["svc"][(PROTO.get(row[iPr], "p" + row[iPr]), row[iP])] += 1
            if row[iL] != "BENIGN" and row[iA].strip() == "-1": w["mal"][row[iL]] += 1
    return sorted(W.values(), key=lambda w: (w["start"], w["src"]))

def pctl(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else 0

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def git(*a): return subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True).stdout.strip()

def calibrate():
    t = time.time(); mon = windows("monday")
    p_failed = pctl([w["failed"] for w in mon], CAL_PERCENTILE); p_mb = pctl([w["fwd"] / 1e6 for w in mon], CAL_PERCENTILE)
    cfg = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    cfg.update({
        "config_version": "1.0",
        "status": "calibrated on Monday only - FROZEN; commit before running test",
        "soc_copilot_engine": {"git_tag": "v3-frozen", "git_commit": git("rev-list", "-n", "1", "v3-frozen"), "engine_py_sha256": sha(ROOT / "engine.py")},
        "dataset": {"name": "CIC-IDS2017 (improved; Engelen, Rimmer, Joosen / Liu et al., KU Leuven DistriNet, CNS2022 release)",
                    "version": "CICIDS2017_improved.zip, server Last-Modified 2023-04-27",
                    "source_url": "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip",
                    "downloaded": "2026-12-03", "files_sha256": dict(l.split()[::-1] for l in (DATA / "SHA256SUMS.txt").read_text().splitlines())},
        "adapter_rules": {"window_seconds": WINDOW_S, "calibration_percentile": CAL_PERCENTILE, "feature_mapping": MAPPING},
        "calibration": {"day": "monday", "monday_windows": len(mon), "monday_source_hosts": len({w["src"] for w in mon}),
                        "monday_malicious_windows": sum(bool(w["mal"]) for w in mon),
                        f"p{CAL_PERCENTILE}_failed_per_window": p_failed, f"p{CAL_PERCENTILE}_fwd_mb_per_window": round(p_mb, 4),
                        "scale_failed": round(WATCHDOG_FAILED / p_failed, 6) if p_failed else 1.0,
                        "scale_mb": round(WATCHDOG_MB / p_mb, 6) if p_mb else 1.0,
                        "frozen_engine_thresholds": {"escalate_risk": 25, "high_risk": 50, "auto_action_confidence": engine.AUTO_CONFIDENCE,
                                                     "watchdog_failed": WATCHDOG_FAILED, "watchdog_mb": WATCHDOG_MB}},
        "test_days": DAYS[1:],
    })
    cfg.pop("feature_mapping", None); cfg.pop("test_days_note", None)
    CONFIG.write_text(json.dumps(cfg, indent=2)); print(json.dumps(cfg["calibration"], indent=2), f"\n{time.time()-t:.0f}s")

def to_event(w, cal):
    (proto, port), _ = w["svc"].most_common(1)[0]
    return dict(user=w["src"], hour=datetime.datetime.fromtimestamp(w["start"]).hour, country="US", device=w["src"],
                ip=w["dst"].most_common(1)[0][0], failed=int(round(w["failed"] * cal["scale_failed"])),
                mb_out=w["fwd"] / 1e6 * cal["scale_mb"], process=f"svc:{port}", parent=proto, priv_change=0, note="",
                truth="malicious" if w["mal"] else "benign")

def test():
    cfg = json.loads(CONFIG.read_text())
    if not cfg.get("status", "").startswith("calibrated"): sys.exit("Run calibrate first.")
    if git("status", "--porcelain", "--", "engine.py", "external_eval/cicids2017_config.json", "external_eval/cic_eval.py"):
        sys.exit("Refusing to run: engine.py, the config or this script has uncommitted changes. Commit the frozen config first.")
    if sha(ROOT / "engine.py") != cfg["soc_copilot_engine"]["engine_py_sha256"]: sys.exit("Refusing to run: engine.py differs from the frozen version.")
    cal = cfg["calibration"]; t0 = time.time()
    engine.DB = Path(tempfile.mkdtemp()) / "cic.db"; engine.init(reset=True)
    c = engine.db(); c.execute("DELETE FROM events"); c.commit()          # drop the synthetic demo baseline: real data only
    res = {}
    for day in DAYS:
        ws = windows(day); stats = collections.Counter(); per_attack = {}
        for w in ws:
            e = to_event(w, cal)
            cid = engine.run_team(c, engine._ingest(c, e, float(w["start"]), source="splunk"))
            x = dict(c.execute("SELECT route, risk, watchdog, peer FROM cases WHERE id=?", (cid,)).fetchone())
            mal = e["truth"] == "malicious"; esc = x["route"] != "auto-closed"
            stats["tp" if mal and esc else "fn" if mal else "fp" if esc else "tn"] += 1
            stats["escalated"] += esc; stats["disagree"] += x["route"].endswith("agents disagree")
            for name, v in (("triage", x["risk"] >= 50), ("watchdog", json.loads(x["watchdog"])["verdict"] == "malicious"),
                            ("peer", json.loads(x["peer"])["verdict"] == "malicious")):
                stats[f"{name}_{'tp' if mal and v else 'fn' if mal else 'fp' if v else 'tn'}"] += 1
            if mal:
                a = w["mal"].most_common(1)[0][0]; per_attack.setdefault(a, [0, 0]); per_attack[a][0] += 1; per_attack[a][1] += esc
        c.commit()
        stats["agent_actions"] = c.execute("SELECT COUNT(*) FROM actions WHERE status='done by agent'").fetchone()[0]
        res[day] = {"windows": len(ws), **stats, "per_attack": per_attack}; print(day, len(ws), dict(stats), f"{time.time()-t0:.0f}s", flush=True)
    c.close(); report(cfg, res)

def report(cfg, res):
    def m(s, p=""):
        tp, fp, tn, fn = (s.get(p + k, 0) for k in ("tp", "fp", "tn", "fn"))
        f = lambda a, b: f"{100*a/b:.1f}%" if b else "n/a"
        return tp, fp, tn, fn, f(tp, tp + fn), f(tp, tp + fp), f(fp, fp + tn)
    tot = collections.Counter(); att = {}
    for d in DAYS[1:]:
        for k, v in res[d].items():
            if isinstance(v, int): tot[k] += v
        for a, (n, k) in res[d]["per_attack"].items(): att.setdefault(a, [0, 0]); att[a][0] += n; att[a][1] += k
    L = ["# SOC Copilot v3 (frozen) on CIC-IDS2017 (improved) - external validation",
         f"Run {time.strftime('%Y-%m-%d %H:%M')} · engine `{cfg['soc_copilot_engine']['git_commit'][:7]}` (tag v3-frozen) · config v{cfg['config_version']} · "
         f"unit = one source host x {WINDOW_S//60}-minute window", "",
         "**Scope:** network-level detection, peer-agent disagreement and analyst escalation only. No users, devices, processes, geography or login outcomes exist in this dataset, so identity-based behavioral detection is not evaluated.", "",
         "## Tuesday-Friday (test days, run once)", "| Day | Windows | TP | FP | TN | FN | Recall | Precision | FP rate | Sent to analysts | Agents disagree |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for d in DAYS[1:] + ["TOTAL"]:
        s = tot if d == "TOTAL" else res[d]; tp, fp, tn, fn, rc, pr, fr = m(s)
        L.append(f"| {d.title()} | {s['windows']} | {tp} | {fp} | {tn} | {fn} | {rc} | {pr} | {fr} | {s['escalated']} | {s['disagree']} |")
    s = res["monday"]; tp, fp, tn, fn, rc, pr, fr = m(s)
    L += ["", f"Monday (calibration day, benign baseline): {s['windows']} windows, {fp} sent to analysts (FP rate {fr}). Not part of the test result.", "",
          "## Each agent alone (Tuesday-Friday)", "| Agent | Recall | Precision | FP rate |", "|---|---|---|---|"]
    for a in ("triage", "watchdog", "peer"):
        _, _, _, _, rc, pr, fr = m(tot, a + "_"); L.append(f"| {a} | {rc} | {pr} | {fr} |")
    L += ["", "## Recall by attack (windows sent to analysts / malicious windows)", "| Attack | Sent to analysts |", "|---|---|"]
    L += [f"| {a} | {k}/{n} ({100*k/n:.1f}%) |" for a, (n, k) in sorted(att.items(), key=lambda x: -x[1][0])]
    L += ["", "## Limits", "- Original CIC-IDS2017 is lab traffic from 2017; the improved release fixes known labeling/flow errors but it is still a lab dataset.",
          "- The unit is a host-window, not a flow: one malicious flow makes the whole window malicious. Flow-level numbers in other papers are not comparable.",
          "- Several v3 signals cannot fire here (new device, new country, privilege change, encoded PowerShell, LOLBins, injection). This tests a subset of the system.",
          "- Thresholds and mapping were fixed before the test days were read; nothing was changed after seeing these results.", "",
          "Machine-readable results: `cicids2017_results.json`."]
    (HERE / "cicids2017_results.md").write_text("\n".join(L)); (HERE / "cicids2017_results.json").write_text(json.dumps(res, indent=1)); print("\n".join(L))

if __name__ == "__main__":
    {"calibrate": calibrate, "test": test}[sys.argv[1] if len(sys.argv) > 1 else ""]()
