"""Audit of the frozen CIC-IDS2017 run (tag cic-results-v1). Does NOT change the engine, the adapter or the calibration.

    python3 external_eval/cic_audit.py

1. Re-runs the identical frozen pipeline (engine v3-frozen + frozen config) and refuses to continue unless every per-day
   count matches the committed cicids2017_results.json exactly (reproducibility check).
2. Keeps case-level detail (cicids2017_cases.csv) and writes cicids2017_audit.md.
Everything in section 6 is DIAGNOSTIC: it describes why v3 behaved as it did. It must not be used to tune v4 and then be
reported as an independent CIC-IDS2017 result.
"""
import collections, csv, ipaddress, json, sys, tempfile, time
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent))
import cic_eval as X, engine  # noqa: E402

cfg = json.loads(X.CONFIG.read_text()); cal = cfg["calibration"]
committed = json.loads((HERE / "cicids2017_results.json").read_text())
if X.git("status", "--porcelain", "--", "engine.py", "external_eval/cicids2017_config.json", "external_eval/cic_eval.py"):
    sys.exit("engine/config/adapter have uncommitted changes - audit must use the frozen versions")
if X.sha(X.ROOT / "engine.py") != cfg["soc_copilot_engine"]["engine_py_sha256"]: sys.exit("engine.py is not the frozen version")

def net16(ip): return ".".join(ip.split(".")[:2])
def internal(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False

# ---------------- 1. re-run with case-level capture ----------------
engine.DB = Path(tempfile.mkdtemp()) / "audit.db"; engine.init(reset=True)
c = engine.db(); c.execute("DELETE FROM events"); c.commit()
host_seen, org_seen_ever, org_hosts_by_net = collections.defaultdict(set), set(), collections.defaultdict(set)
cases = []
for day in X.DAYS:
    for w in X.windows(day):
        e = X.to_event(w, cal); n = net16(e["ip"])
        feat = dict(dst_internal=internal(e["ip"]), host_first_net=n not in host_seen[w["src"]], org_first_net_ever=n not in org_seen_ever,
                    hosts_seen_on_net=len(org_hosts_by_net[n] - {w["src"]}), distinct_dst=len(w["dst"]), dst_port=e["process"][4:], proto=e["parent"])
        cid = engine.run_team(c, engine._ingest(c, e, float(w["start"]), source="splunk"))
        x = dict(c.execute("SELECT route, risk, confidence, watchdog, peer, factors FROM cases WHERE id=?", (cid,)).fetchone())
        wd, pe = json.loads(x["watchdog"]), json.loads(x["peer"])
        auto = c.execute("SELECT COUNT(*) FROM actions WHERE case_id=? AND status='done by agent'", (cid,)).fetchone()[0]
        cases.append(dict(day=day, start=w["start"], src=w["src"], dst=e["ip"], truth=e["truth"], attack=w["mal"].most_common(1)[0][0] if w["mal"] else "",
                          route=x["route"], risk=x["risk"], tri=x["risk"] >= 50, wd=wd["verdict"] == "malicious", peer=pe["verdict"] == "malicious",
                          peer_findings=" | ".join(pe["findings"]), wd_hits=" | ".join(wd["hits"]), auto_actions=auto, **feat))
        host_seen[w["src"]].add(n); org_seen_ever.add(n); org_hosts_by_net[n].add(w["src"])
    c.commit()
c.close()

# reproducibility check against the committed run
for day in X.DAYS:
    D = [k for k in cases if k["day"] == day]; esc = lambda k: k["route"] != "auto-closed"; mal = lambda k: k["truth"] == "malicious"
    got = dict(windows=len(D), tp=sum(esc(k) and mal(k) for k in D), fp=sum(esc(k) and not mal(k) for k in D),
               tn=sum(not esc(k) and not mal(k) for k in D), fn=sum(not esc(k) and mal(k) for k in D), escalated=sum(map(esc, D)),
               disagree=sum(k["route"].endswith("agents disagree") for k in D))
    want = {k: committed[day].get(k, 0) for k in got}
    if got != want: sys.exit(f"REPRODUCIBILITY FAILURE on {day}: committed {want} vs re-run {got}")
print("re-run reproduces the committed results exactly")
with open(HERE / "cicids2017_cases.csv", "w", newline="") as f:
    wr = csv.DictWriter(f, fieldnames=list(cases[0])); wr.writeheader(); wr.writerows(cases)

# ---------------- helpers ----------------
TEST = [k for k in cases if k["day"] != "monday"]; MON = [k for k in cases if k["day"] == "monday"]
def P(a, b): return f"{100*a/b:.1f}%" if b else "n/a"
def cmx(rows, pred):
    tp = sum(pred(k) and k["truth"] == "malicious" for k in rows); fp = sum(pred(k) and k["truth"] != "malicious" for k in rows)
    fn = sum(not pred(k) and k["truth"] == "malicious" for k in rows); tn = len(rows) - tp - fp - fn; return tp, fp, tn, fn
def mrow(name, rows, pred):
    tp, fp, tn, fn = cmx(rows, pred)
    return f"| {name} | {tp} | {fp} | {tn} | {fn} | {P(tp, tp+fn)} | {P(tp, tp+fp)} | {P(fp, fp+tn)} | {tp+fp} |"
MH = ["| | TP | FP | TN | FN | Recall | Precision | FP rate | Flagged |", "|---|---|---|---|---|---|---|---|---|"]
ESC = lambda k: k["route"] != "auto-closed"
L = ["# Audit of the CIC-IDS2017 (improved) run of frozen SOC Copilot v3",
     f"Generated {time.strftime('%Y-%m-%d %H:%M')} · engine tag v3-frozen · calibration tag cic-calibration-frozen · results tag cic-results-v1",
     "Reproducibility: re-running the frozen pipeline reproduced every committed per-day count exactly.", "",
     "**Definitions.** One case = one source IP x 5-minute window (all flows that host started in that window). A case is *malicious* if it contains "
     "at least one flow labeled as an attack with Attempted Category = -1 ('Attempted' flows count as benign, per the dataset authors). "
     "*Escalated* = route is not auto-closed (sent for analyst review). TP = escalated & malicious; FP = escalated & benign; FN = auto-closed & malicious; "
     "TN = auto-closed & benign. Recall = TP/(TP+FN); Precision = TP/(TP+FP) = true-positive escalations / all escalations; FP rate = FP/(FP+TN).", ""]

# ---------------- 1. confusion matrix ----------------
tp, fp, tn, fn = cmx(TEST, ESC)
L += ["## 1. Confusion matrix (Tuesday-Friday, whole system)", "| | Malicious | Benign | Total |", "|---|---|---|---|",
      f"| Escalated to analysts | **TP {tp}** | **FP {fp}** | {tp+fp} |", f"| Auto-closed | **FN {fn}** | **TN {tn}** | {fn+tn} |",
      f"| Total | {tp+fn} | {fp+tn} | {len(TEST)} |", "",
      f"Recall {tp}/{tp+fn} = {P(tp, tp+fn)} · Precision {tp}/{tp+fp} = {P(tp, tp+fp)} · FP rate {fp}/{fp+tn} = {P(fp, fp+tn)} · "
      f"Escalation rate {P(tp+fp, len(TEST))}. Precision uses true-positive *escalations* only.", "",
      f"Low-impact actions agents took alone (Tue-Fri): {sum(k['auto_actions'] for k in TEST)}, of which on benign cases: "
      f"{sum(k['auto_actions'] for k in TEST if k['truth'] != 'malicious')}. (The `agent_actions` field in cicids2017_results.json is cumulative across days - a reporting quirk, not a per-day count.)", ""]

# ---------------- 2. per-agent ----------------
L += ["## 2. Each agent alone (Tuesday-Friday)", *MH, mrow("Triage (risk >= 50)", TEST, lambda k: k["tri"]), mrow("Watchdog (signatures)", TEST, lambda k: k["wd"]),
      mrow("Peer (org-wide rarity)", TEST, lambda k: k["peer"]), mrow("Any agent says malicious", TEST, lambda k: k["tri"] or k["wd"] or k["peer"]),
      mrow("Majority (2 of 3)", TEST, lambda k: k["tri"] + k["wd"] + k["peer"] >= 2), mrow("Whole system (as deployed)", TEST, ESC), ""]

# ---------------- 3. disagreement-only escalations ----------------
DIS = [k for k in TEST if k["route"].endswith("agents disagree")]
ONLY = [k for k in DIS if k["risk"] < 25]          # would have been auto-closed by risk alone
def who(k): return "+".join(n for n, v in (("triage", k["tri"]), ("watchdog", k["wd"]), ("peer", k["peer"])) if v) or "none"
dz = collections.Counter((who(k), k["truth"]) for k in ONLY)
L += ["## 3. Escalations caused exclusively by disagreement",
      f"Routing order in v3: untrusted input -> agents disagree -> risk >= 50 -> risk >= 25 -> auto-close. A disagreement case is caused *exclusively* by disagreement when its risk is < 25 (otherwise risk alone would also have escalated it).",
      f"- Cases routed as 'agents disagree': {len(DIS)} ({sum(k['truth']=='malicious' for k in DIS)} malicious).",
      f"- Of these, escalated **only** because of disagreement (risk < 25): **{len(ONLY)}** = {P(len(ONLY), tp+fp)} of all escalations; "
      f"{sum(k['truth']=='malicious' for k in ONLY)} malicious, {sum(k['truth']!='malicious' for k in ONLY)} benign "
      f"(precision {P(sum(k['truth']=='malicious' for k in ONLY), len(ONLY))}).",
      f"- Without the disagreement rule, recall would drop to {P(tp - sum(k['truth']=='malicious' for k in ONLY), tp+fn)} and FP to {fp - sum(k['truth']!='malicious' for k in ONLY)} cases (counterfactual on the same data; diagnostic only).", "",
      "| Which agent(s) said malicious | Malicious | Benign |", "|---|---|---|"]
L += [f"| {w} | {dz[(w, 'malicious')]} | {dz[(w, 'benign')]} |" for w in sorted({w for w, _ in dz}, key=lambda w: -(dz[(w, 'benign')] + dz[(w, 'malicious')]))] + [""]

# ---------------- 4. attack categories ----------------
cats = sorted({k["attack"] for k in TEST if k["attack"]}, key=lambda a: -sum(k["attack"] == a for k in TEST))
L += ["## 4. Attack-category performance (malicious cases; recall of each decision maker)",
      "| Attack | Cases | Distinct source hosts | System | Triage | Watchdog | Peer | Escalated only by disagreement |", "|---|---|---|---|---|---|---|---|"]
for a in cats:
    R = [k for k in TEST if k["attack"] == a]; n = len(R)
    L.append(f"| {a} | {n} | {len({k['src'] for k in R})} | {P(sum(map(ESC, R)), n)} | {P(sum(k['tri'] for k in R), n)} | {P(sum(k['wd'] for k in R), n)} | "
             f"{P(sum(k['peer'] for k in R), n)} | {sum(k in ONLY for k in R)} |")
L += ["", "Category counts are small (2-48 cases); a single case moves a category's recall by 2-50 points.", ""]

# ---------------- 5. daily ----------------
L += ["## 5. Daily performance", "| Day | Cases | TP | FP | TN | FN | Recall | Precision | FP rate | Escalated | Disagreement-only escalations |", "|---|---|---|---|---|---|---|---|---|---|---|"]
for d in X.DAYS:
    R = [k for k in cases if k["day"] == d]; a, b, cc, dd = cmx(R, ESC)
    L.append(f"| {d.title()}{' (calibration)' if d == 'monday' else ''} | {len(R)} | {a} | {b} | {cc} | {dd} | {P(a, a+dd)} | {P(a, a+b)} | {P(b, b+cc)} | {a+b} | {sum(1 for k in R if k['route'].endswith('agents disagree') and k['risk'] < 25)} |")
L += [""]

# ---------------- 6. first-seen destination ----------------
def fk(k):
    f = k["peer_findings"]; out = []
    if "no one else in the org ran" in f: out.append("rare service (port) org-wide")
    if "is new to the whole org" in f: out.append("destination /16 new to org (engine view)")
    if "org median" in f: out.append("volume > 4x org median")
    return out
pf = collections.Counter(); pft = collections.Counter()
for k in TEST:
    if k["peer"]:
        key = " + ".join(fk(k)) or "(none)"; pf[key] += 1; pft[(key, k["truth"])] += 1
L += ["## 6. First-seen destination analysis (diagnostic - not for tuning v4 on this dataset)",
      "### 6a. What made the peer agent say 'malicious' (Tuesday-Friday)", "| Peer finding(s) | Cases | Malicious | Benign | Precision |", "|---|---|---|---|---|"]
for key, n in pf.most_common():
    m = pft[(key, "malicious")]; L.append(f"| {key} | {n} | {m} | {n-m} | {P(m, n)} |")
L += ["", "Peer verdict rule in v3: malicious if a 'rare service' or 'volume' finding is present, or if two findings co-occur. "
      "A new-destination finding alone does not flip the verdict.", "",
      "### 6b. Destination novelty vs maliciousness (all Tuesday-Friday cases; destination = most frequent Dst IP in the window)",
      "| Indicator | Cases | Malicious | P(malicious \\| indicator) | Share of all malicious cases |", "|---|---|---|---|---|"]
mal_total = sum(k["truth"] == "malicious" for k in TEST)
for name, f in [("dst /16 first seen for this host (ever)", lambda k: k["host_first_net"]),
                ("dst /16 first seen org-wide (ever, since Monday)", lambda k: k["org_first_net_ever"]),
                ("dst /16 seen org-wide before, but not by this host", lambda k: k["host_first_net"] and not k["org_first_net_ever"]),
                ("dst /16 already contacted by >= 3 other hosts", lambda k: k["hosts_seen_on_net"] >= 3),
                ("destination internal (RFC 1918)", lambda k: k["dst_internal"]), ("destination external", lambda k: not k["dst_internal"]),
                ("most frequent dst port is 53 (DNS)", lambda k: k["dst_port"] == "53"),
                ("most frequent dst port >= 1024", lambda k: k["dst_port"].isdigit() and int(k["dst_port"]) >= 1024),
                ("all cases (base rate)", lambda k: True)]:
    R = [k for k in TEST if f(k)]; m = sum(k["truth"] == "malicious" for k in R)
    L.append(f"| {name} | {len(R)} | {m} | {P(m, len(R))} | {P(m, mal_total)} |")
_st = [k["start"] for k in cases]; import statistics as _s
span_h = _s.median(_st[i] - _st[i-600] for i in range(600, len(_st))) / 3600
mem = sum(1 for k in TEST if "is new to the whole org" in k["peer_findings"] and not k["org_first_net_ever"])
newf = sum(1 for k in TEST if "is new to the whole org" in k["peer_findings"])
L += ["", "### 6c. Mechanisms found",
      f"- **Short org memory.** The peer agent looks back only the last 600 events; in this dataset that covers a median of **{span_h:.1f} hours** of traffic. "
      f"Of {newf} 'destination new to the whole org' findings, **{mem} ({P(mem, newf)})** were destinations the org *had* contacted earlier - the agent had forgotten them.",
      f"- **Rare service = most frequent destination port.** For client traffic the most frequent destination port is often a service like 443/80, but when it is a high or unusual port the 'no one else ran tcp -> svc:PORT' finding fires. "
      f"Cases whose most frequent dst port is >= 1024 are listed in 6b.",
      "- **DNS context:** the dataset has flow records only (no DNS query names or answers), so destination reputation or domain age cannot be checked. Port 53 is visible as a service only.",
      "- **New vs suspicious:** compare P(malicious | indicator) with the base rate in 6b. An indicator is only useful if it is clearly above the base rate *and* covers a meaningful share of malicious cases.", ""]

# ---------------- 7. limitations + dependence ----------------
def episodes(rows):
    eps = []; last = {}
    for k in sorted(rows, key=lambda k: (k["src"], k["attack"], k["start"])):
        key = (k["src"], k["attack"])
        if key in last and k["start"] - last[key][-1]["start"] <= 2 * X.WINDOW_S: last[key].append(k)
        else: last[key] = [k]; eps.append(last[key])
    return eps
EP = episodes([k for k in TEST if k["truth"] == "malicious"]); ep_hit = sum(any(map(ESC, e)) for e in EP)
fp_hosts = collections.Counter(k["src"] for k in TEST if ESC(k) and k["truth"] != "malicious")
top5 = sum(n for _, n in fp_hosts.most_common(5)); mal_hosts = collections.Counter(k["src"] for k in TEST if k["truth"] == "malicious")
L += ["## 7. Limitations, dependence and reproducibility",
      "### Dependence between cases",
      f"- {mal_total} malicious cases come from **{len(mal_hosts)} source hosts**; the top host accounts for {mal_hosts.most_common(1)[0][1]} ({P(mal_hosts.most_common(1)[0][1], mal_total)}). "
      f"Top malicious sources: {', '.join(f'{h} ({n})' for h, n in mal_hosts.most_common(4))}.",
      f"- Grouping consecutive malicious windows from the same host and attack (gap <= 10 min) gives **{len(EP)} attack episodes**; "
      f"**{ep_hit} ({P(ep_hit, len(EP))})** had at least one window sent to analysts. Episode-level recall is a better estimate of 'incidents caught' than case-level recall, but episodes are still not independent (same attacker, same lab, scripted schedule).",
      f"- False positives are concentrated: {len(fp_hosts)} hosts produced {sum(fp_hosts.values())} FP cases; the top 5 hosts produced {top5} ({P(top5, sum(fp_hosts.values()))}).",
      "- Cases are therefore **not** independent trials; confidence intervals computed as if they were would be too narrow.",
      "### Other limitations",
      "- CIC-IDS2017 is a scripted 2017 lab capture with a fixed attack schedule and network; results may not transfer to other environments.",
      "- The 5-minute source-host window is an evaluation choice, not an established incident unit; other window sizes would change every number.",
      "- Many v3 signals cannot fire (new device, new country, privilege change, encoded PowerShell, LOLBins, prompt injection): this is a partial test of the system.",
      "- Only the most frequent destination and port per window are passed to the agents; minority destinations in a window are invisible to them.",
      "- Monday is both the calibration day and the baseline history; Monday's own FP rate is in-sample and not a test result.",
      "### Reproducibility",
      f"- Engine: tag `v3-frozen`, commit `{cfg['soc_copilot_engine']['git_commit'][:7]}`, engine.py SHA-256 `{cfg['soc_copilot_engine']['engine_py_sha256'][:16]}...`",
      "- Adapter + calibration: tag `cic-calibration-frozen` (`external_eval/cic_eval.py`, `cicids2017_config.json`); results: tag `cic-results-v1`.",
      f"- Dataset: {cfg['dataset']['source_url']} ({cfg['dataset']['version']}); SHA-256 per file in the config.",
      "- Re-run: `python3 external_eval/cic_eval.py test` (results) and `python3 external_eval/cic_audit.py` (this audit; verifies it reproduces the committed counts).",
      "- Case-level data: `cicids2017_cases.csv` (one row per case, all fields used above)."]
(HERE / "cicids2017_audit.md").write_text("\n".join(L)); print("\n".join(L))
