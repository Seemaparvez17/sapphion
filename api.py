"""SAPPHION - read-only API layer.

Exposes data; makes no security decisions. Does NOT import engine.py (agent/decision logic).
Every request names its data source explicitly (?source=...), validated against an allowlist:
  live        soc.db, opened read-only here (writes happen only through app.py's POST handlers -> engine)
  cic-v3      research_data/cic_v3.sqlite      (frozen v3 evaluation; immutable)
  cic-v4-dev  research_data/cic_v4_dev.sqlite  (development runs; configuration metrics only; immutable)
All SQL is parameterized; filters are validated; page_size is bounded.
"""
import json, re, sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = {
    "live": {"path": ROOT / "soc.db", "label": "Live demo (synthetic)", "kind": "live", "cases": True},
    "cic-v3": {"path": ROOT / "research_data" / "cic_v3.sqlite", "label": "CIC-IDS2017 · frozen v3 evaluation", "kind": "research", "cases": True},
    "cic-v4-dev": {"path": ROOT / "research_data" / "cic_v4_dev.sqlite", "label": "CIC-IDS2017 · v4 development", "kind": "research", "cases": False},
}
REPORTS = {"audit": "cicids2017_audit.md", "results": "cicids2017_results.md", "v4_dev": "cicids2017_v4_dev.md", "v4_design": "V4_DESIGN.md",
           "v5_design": "V5_RESEARCH_DESIGN.md", "peer_stats": "peer_stats.md", "reproduce": "REPRODUCE.md", "freeze": "FREEZE.md"}
MAX_PAGE = 100

class ApiError(Exception):
    def __init__(self, code, msg): super().__init__(msg); self.code = code

def _conn(source):
    s = SOURCES.get(source)
    if not s: raise ApiError(400, f"unknown source {source!r}; allowed: {', '.join(SOURCES)}")
    if not s["path"].exists(): raise ApiError(503, f"data source {source!r} is not available ({s['path'].name} missing)")
    uri = f"file:{s['path']}?mode=ro" + ("&immutable=1" if s["kind"] == "research" else "")
    c = sqlite3.connect(uri, uri=True); c.row_factory = sqlite3.Row; return c

def _meta(c):
    try: return {r["key"]: (json.loads(r["value"]) if r["value"][:1] in "[{" else r["value"]) for r in c.execute("SELECT key, value FROM meta")}
    except sqlite3.OperationalError: return {}

# One normalized case shape for every source. Live verdicts are read from the JSON the engine stored; nothing is recomputed.
LIVE_CASES = """SELECT cases.id AS id, events.ts AS ts, date(events.ts,'unixepoch','localtime') AS day, events.user AS host, events.ip AS dst,
  cases.risk AS risk, cases.confidence AS confidence, cases.route AS route, CASE WHEN cases.route LIKE 'analyst%' THEN 1 ELSE 0 END AS escalated,
  events.truth AS truth, '' AS attack, CASE WHEN cases.risk >= 50 THEN 1 ELSE 0 END AS tri,
  CASE WHEN json_extract(cases.watchdog,'$.verdict')='malicious' THEN 1 ELSE 0 END AS wd,
  CASE WHEN json_extract(cases.peer,'$.verdict')='malicious' THEN 1 ELSE 0 END AS peer,
  cases.peer AS peer_json, cases.watchdog AS wd_json, cases.explanation AS explanation, cases.mitre AS technique, events.source AS feed,
  coalesce(events.parent,'') || ' -> ' || coalesce(events.process,'') AS service, cases.analyst AS analyst, cases.decision AS decision, cases.override AS override,
  CASE WHEN cases.route LIKE 'analyst%' THEN (CASE WHEN events.truth='malicious' THEN 'tp' ELSE 'fp' END)
       ELSE (CASE WHEN events.truth='malicious' THEN 'fn' ELSE 'tn' END) END AS outcome
  FROM cases JOIN events ON events.id = cases.event_id"""
RESEARCH_CASES = "SELECT * FROM cases"

def _base(source): return LIVE_CASES if SOURCES[source]["kind"] == "live" else RESEARCH_CASES

def _need_cases(source):
    if not SOURCES[source]["cases"]:
        raise ApiError(404, f"{SOURCES[source]['label']} has no case-level data (configuration metrics only). See Research Analytics.")

def _int(q, k, default, lo, hi):
    try: v = int(q.get(k, default))
    except (TypeError, ValueError): raise ApiError(400, f"{k} must be an integer")
    return max(lo, min(hi, v))

def _str(q, k, allowed=None, maxlen=80):
    v = (q.get(k) or "").strip()[:maxlen]
    if v and allowed is not None and v not in allowed: raise ApiError(400, f"{k} must be one of {sorted(allowed)}")
    return v

def _pattern(r):  # which agents said malicious
    return "".join("1" if r[k] else "0" for k in ("tri", "wd", "peer"))

def _agreement(r):
    votes = {"triage": bool(r["tri"]), "watchdog": bool(r["wd"]), "peer": bool(r["peer"])}
    mal = [a for a, v in votes.items() if v]
    if not mal: return {"status": "agree", "text": "All three agents judged this benign."}
    if len(mal) == 3: return {"status": "agree", "text": "All three agents judged this malicious."}
    ben = [a for a, v in votes.items() if not v]
    return {"status": "disagree", "text": f"{' and '.join(mal).capitalize()} said malicious; {' and '.join(ben)} said benign."}

def _case_row(r):
    d = dict(r)
    for k in ("escalated", "tri", "wd", "peer"): d[k] = bool(d[k])
    if "peer_json" in d:  # live: findings come from the engine's stored JSON
        pj = json.loads(d.pop("peer_json") or "{}"); wj = json.loads(d.pop("wd_json") or "{}")
        d["peer_findings"] = " | ".join(pj.get("findings", [])); d["wd_hits"] = " | ".join(wj.get("hits", []))
    d["pattern"] = _pattern(r); d["agreement"] = _agreement(r)["status"]
    return d

# ---------------- filters ----------------
FILTERS = {"status": {"escalated", "auto-closed", "recorded", "disagree"}, "truth": {"malicious", "benign"}, "outcome": {"tp", "fp", "tn", "fn"},
           "agent": {"triage", "watchdog", "peer", "none"}, "pattern": {f"{a}{b}{c}" for a in "01" for b in "01" for c in "01"},
           "decision": {"threat", "false_alarm", "pending"}, "sort": {"time", "-time", "risk", "-risk"}}

def _where(source, q):
    w, a = [], []
    st = _str(q, "status", FILTERS["status"])
    if st == "escalated": w.append("escalated = 1")
    elif st == "auto-closed": w.append("route = 'auto-closed'")
    elif st == "recorded": w.append("route LIKE 'recorded%'")
    elif st == "disagree": w.append("route LIKE '%agents disagree'")
    if (t := _str(q, "truth", FILTERS["truth"])): w.append("truth = ?"); a.append(t)
    if (o := _str(q, "outcome", FILTERS["outcome"])): w.append("outcome = ?"); a.append(o)
    ag = _str(q, "agent", FILTERS["agent"])
    if ag == "triage": w.append("tri = 1")
    elif ag == "watchdog": w.append("wd = 1")
    elif ag == "peer": w.append("peer = 1")
    elif ag == "none": w.append("tri = 0 AND wd = 0 AND peer = 0")
    if (p := _str(q, "pattern", FILTERS["pattern"])): w.append("tri = ? AND wd = ? AND peer = ?"); a += [int(p[0]), int(p[1]), int(p[2])]
    if (h := _str(q, "host")): w.append("host = ?"); a.append(h)
    if (d := _str(q, "day")):
        if not re.fullmatch(r"[a-z]+|\d{4}-\d{2}-\d{2}", d): raise ApiError(400, "day must be a weekday name or YYYY-MM-DD")
        w.append("day = ?"); a.append(d)
    if (atk := _str(q, "attack")): w.append("attack = ?"); a.append(atk)
    if (route := _str(q, "route", maxlen=120)): w.append("route = ?"); a.append(route)
    dec = _str(q, "decision", FILTERS["decision"])
    if dec == "pending": w.append("escalated = 1 AND decision IS NULL")
    elif dec: w.append("decision = ?"); a.append(dec)
    if "min_risk" in q: w.append("risk >= ?"); a.append(_int(q, "min_risk", 0, 0, 100))
    if (s := _str(q, "q")): w.append("(host LIKE ? OR dst LIKE ? OR attack LIKE ? OR route LIKE ?)"); a += [f"%{s}%"] * 4
    if q.get("test_days") == "1" and SOURCES[source]["kind"] == "research": w.append("day != 'monday'")
    return (" WHERE " + " AND ".join(w)) if w else "", a

def cases(source, q):
    _need_cases(source); c = _conn(source)
    where, args = _where(source, q)
    page = _int(q, "page", 1, 1, 10**6); size = _int(q, "page_size", 25, 1, MAX_PAGE)
    order = {"time": "ts ASC, id ASC", "-time": "ts DESC, id DESC", "risk": "risk ASC, id ASC", "-risk": "risk DESC, id DESC"}[_str(q, "sort", FILTERS["sort"]) or "-time"]
    total = c.execute(f"SELECT COUNT(*) FROM ({_base(source)}){where}", args).fetchone()[0]
    rows = [_case_row(r) for r in c.execute(f"SELECT * FROM ({_base(source)}){where} ORDER BY {order} LIMIT ? OFFSET ?", args + [size, (page - 1) * size])]
    c.close(); return {"source": source, "total": total, "page": page, "page_size": size, "pages": max(1, -(-total // size)), "cases": rows}

def case(source, cid):
    _need_cases(source); c = _conn(source)
    r = c.execute(f"SELECT * FROM ({_base(source)}) WHERE id = ?", (cid,)).fetchone()
    if not r: raise ApiError(404, f"case {cid} not found in {source}")
    d = _case_row(r); live = SOURCES[source]["kind"] == "live"
    d["agents"] = {
        "triage": {"verdict": "malicious" if d["tri"] else "benign", "risk": d["risk"], "rule": "malicious when risk >= 50",
                   "detail": (json.loads(c.execute("SELECT factors FROM cases WHERE id=?", (cid,)).fetchone()[0] or "{}") if live else None)},
        "watchdog": {"verdict": "malicious" if d["wd"] else "benign", "hits": [x for x in (d["wd_hits"] or "").split(" | ") if x]},
        "peer": {"verdict": "malicious" if d["peer"] else "benign", "findings": [x for x in (d["peer_findings"] or "").split(" | ") if x]},
    }
    d["agreement_detail"] = _agreement(r)
    d["escalation_reason"] = d["route"]
    # timeline: neighbouring cases of the same host (case-level; flows are not in the research snapshot)
    tl = c.execute(f"SELECT * FROM ({_base(source)}) WHERE host = ? AND ts BETWEEN ? AND ? ORDER BY ts, id LIMIT 60", (d["host"], d["ts"] - 3600, d["ts"] + 3600)).fetchall()
    d["timeline"] = [{k: x[k] for k in ("id", "ts", "dst", "route", "risk", "truth", "attack", "service")} | {"pattern": _pattern(x)} for x in tl]
    if live:
        raw = dict(c.execute("SELECT cases.evidence, cases.inj, cases.note, cases.decided_ts FROM cases WHERE id=?", (cid,)).fetchone())
        d["evidence"] = json.loads(raw["evidence"] or "{}"); d["input_guard"] = json.loads(raw["inj"] or "[]"); d["note"] = raw["note"]; d["decided_ts"] = raw["decided_ts"]
        d["actions"] = [dict(a) | {"sig": None} for a in c.execute("SELECT id, action, impact, status, requested_by, approved_by, executed, ts FROM actions WHERE case_id=? ORDER BY id", (cid,))]
        d["guard"] = [dict(g) for g in c.execute("SELECT ts, layer, kind, agent, detail, outcome FROM guard WHERE case_id=? ORDER BY id", (cid,))]
        d["audit"] = [dict(l) for l in c.execute("SELECT ts, who, what FROM log WHERE what LIKE ? ORDER BY ts", (f"%case {cid}%",))]
        d["evidence_level"] = "full (live engine record)"; d["editable"] = True
    else:
        m = _meta(c); d["evidence_level"] = m.get("evidence_level"); d["evidence_note"] = m.get("evidence_note"); d["editable"] = False
        d["context"] = {k: d.get(k) for k in ("dst_internal", "host_first_net", "org_first_net_ever", "hosts_seen_on_net", "distinct_dst")}
    c.close(); return {"source": source, "case": d}

def overview(source):
    c = _conn(source); s = SOURCES[source]; out = {"source": source, "label": s["label"], "kind": s["kind"], "meta": {}}
    m = _meta(c); out["meta"] = {k: m.get(k) for k in ("warning", "kind", "evidence_level", "engine_tag", "engine_commit", "results_tag", "run_id") if k in m}
    if not s["cases"]:
        out["configs"] = [dict(r) for r in c.execute("SELECT * FROM configs ORDER BY run, rowid")]; c.close(); return out
    base = _base(source); scope = " WHERE day != 'monday'" if s["kind"] == "research" else ""
    agg = dict(c.execute(f"""SELECT COUNT(*) total, SUM(escalated) escalated, SUM(route='auto-closed') auto_closed, SUM(route LIKE 'recorded%') recorded,
        SUM(route LIKE '%agents disagree') disagree, SUM(outcome='tp') tp, SUM(outcome='fp') fp, SUM(outcome='tn') tn, SUM(outcome='fn') fn,
        SUM(escalated=1 AND decision IS NULL) open_cases, SUM(decision IS NOT NULL) decided, SUM(tri) tri_flags, SUM(wd) wd_flags, SUM(peer) peer_flags, SUM(override=1) overrides, COUNT(DISTINCT host) hosts FROM ({base}){scope}""").fetchone())
    agg = {k: (v or 0) for k, v in agg.items()}
    out["totals"] = agg; out["scope"] = "Tuesday-Friday (test days)" if scope else "all live cases"
    bucket = "day" if s["kind"] == "research" else "strftime('%Y-%m-%d %H:%M', ts, 'unixepoch', 'localtime')"
    out["trend"] = [dict(r) for r in c.execute(f"SELECT {bucket} AS bucket, COUNT(*) total, SUM(escalated) escalated, SUM(truth='malicious') malicious, MIN(ts) t "
                                               f"FROM ({base}) GROUP BY bucket ORDER BY t")]
    out["top_hosts"] = [dict(r) for r in c.execute(f"SELECT host, SUM(escalated) escalated, SUM(truth='malicious') malicious, COUNT(*) total FROM ({base}){scope} "
                                                   f"GROUP BY host ORDER BY escalated DESC, host LIMIT 8")]
    out["recent"] = [_case_row(r) for r in c.execute(f"SELECT * FROM ({base}) WHERE escalated = 1 ORDER BY ts DESC, id DESC LIMIT 8")]
    if s["kind"] == "live":
        out["status"] = {"pending_approvals": c.execute("SELECT COUNT(*) FROM actions WHERE status='awaiting analyst approval'").fetchone()[0],
                         "agent_actions": c.execute("SELECT COUNT(*) FROM actions WHERE status='done by agent'").fetchone()[0],
                         "refused": c.execute("SELECT COUNT(*) FROM actions WHERE status='refused at execution boundary'").fetchone()[0],
                         "guard_events": c.execute("SELECT COUNT(*) FROM guard").fetchone()[0],
                         "analysts_hired": c.execute("SELECT COUNT(*) FROM analysts WHERE hired=1").fetchone()[0]}
        out["activity"] = [dict(r) for r in c.execute("SELECT ts, who, what FROM log ORDER BY ts DESC LIMIT 12")]
    else:
        out["attacks"] = [dict(r) for r in c.execute(f"SELECT attack, COUNT(*) n, SUM(escalated) caught FROM ({base}){scope} AND attack != '' GROUP BY attack ORDER BY n DESC")]
    c.close(); return out

def agents(source):
    _need_cases(source); c = _conn(source); base = _base(source); scope = " WHERE day != 'monday'" if SOURCES[source]["kind"] == "research" else ""
    rows = c.execute(f"SELECT tri, wd, peer, escalated, truth, route, risk FROM ({base}){scope}").fetchall()
    def stats(key):
        tp = sum(1 for r in rows if r[key] and r["truth"] == "malicious"); fp = sum(1 for r in rows if r[key] and r["truth"] != "malicious")
        fn = sum(1 for r in rows if not r[key] and r["truth"] == "malicious"); tn = len(rows) - tp - fp - fn
        return dict(flagged=tp + fp, tp=tp, fp=fp, tn=tn, fn=fn, recall=tp / (tp + fn) if tp + fn else None, precision=tp / (tp + fp) if tp + fp else None,
                    fp_rate=fp / (fp + tn) if fp + tn else None)
    pats = {}
    for r in rows:
        p = _pattern(r); x = pats.setdefault(p, dict(pattern=p, cases=0, malicious=0, escalated=0, only_by_disagreement=0))
        x["cases"] += 1; x["malicious"] += r["truth"] == "malicious"; x["escalated"] += r["escalated"]
        x["only_by_disagreement"] += bool(r["route"].endswith("agents disagree") and r["risk"] < 25)
    out = {"source": source, "agents": {"triage": stats("tri"), "watchdog": stats("wd"), "peer": stats("peer")},
           "patterns": sorted(pats.values(), key=lambda x: -x["cases"]),
           "descriptions": {"triage": "Behavioral score against the host's own history; malicious when risk >= 50.",
                            "watchdog": "Fixed signatures; never sees triage weights.", "peer": "Compares the host with the whole organization."}}
    if SOURCES[source]["kind"] == "live":
        out["permissions_note"] = "Agent permissions and executor rules: see the Agent security panel (live only)."
        out["guard"] = [dict(g) for g in c.execute("SELECT ts, layer, kind, agent, detail, outcome, case_id FROM guard ORDER BY id DESC LIMIT 50")]
    c.close(); return out

def hosts(source, q):
    _need_cases(source); c = _conn(source); s = _str(q, "q"); base = _base(source)
    w, a = (" WHERE host LIKE ?", [f"%{s}%"]) if s else ("", [])
    rows = [dict(r) for r in c.execute(f"SELECT host, COUNT(*) total, SUM(escalated) escalated, SUM(truth='malicious') malicious, COUNT(DISTINCT dst) destinations "
                                       f"FROM ({base}){w} GROUP BY host ORDER BY escalated DESC, total DESC LIMIT ?", a + [_int(q, 'limit', 40, 1, 200)])]
    c.close(); return {"source": source, "hosts": rows}

def host(source, hid, q):
    _need_cases(source); c = _conn(source); base = _base(source)
    tot = dict(c.execute(f"SELECT COUNT(*) total, SUM(escalated) escalated, SUM(truth='malicious') malicious, MIN(ts) first, MAX(ts) last FROM ({base}) WHERE host = ?", (hid,)).fetchone())
    if not tot["total"]: raise ApiError(404, f"host {hid!r} not found in {source}")
    dsts = [dict(r) for r in c.execute(f"SELECT dst, COUNT(*) n, SUM(escalated) escalated, SUM(truth='malicious') malicious FROM ({base}) WHERE host = ? GROUP BY dst ORDER BY n DESC LIMIT 25", (hid,))]
    svcs = [dict(r) for r in c.execute(f"SELECT service, COUNT(*) n, SUM(escalated) escalated FROM ({base}) WHERE host = ? GROUP BY service ORDER BY n DESC LIMIT 15", (hid,))]
    related = [dict(r) for r in c.execute(f"""SELECT o.host, COUNT(DISTINCT o.dst) shared_destinations, SUM(o.escalated) escalated FROM ({base}) o
        WHERE o.dst IN (SELECT DISTINCT dst FROM ({base}) WHERE host = ?) AND o.host != ? GROUP BY o.host ORDER BY shared_destinations DESC LIMIT 12""", (hid, hid))]
    inbound = [dict(r) for r in c.execute(f"SELECT host, COUNT(*) n, SUM(escalated) escalated FROM ({base}) WHERE dst = ? GROUP BY host ORDER BY n DESC LIMIT 12", (hid,))]
    allc = c.execute(f"SELECT id, ts, escalated, truth, attack FROM ({base}) WHERE host = ? ORDER BY ts, id", (hid,)).fetchall()
    eps, cur = [], None
    for r in allc:  # episodes: consecutive malicious-or-escalated windows <= 10 min apart (same rule as the audit)
        if not (r["escalated"] or r["truth"] == "malicious"): continue
        if cur and r["ts"] - cur["end"] <= 600: cur["end"] = r["ts"]; cur["cases"] += 1; cur["escalated"] += r["escalated"]; cur["malicious"] += r["truth"] == "malicious"
        else: cur = dict(start=r["ts"], end=r["ts"], first_case=r["id"], cases=1, escalated=r["escalated"], malicious=int(r["truth"] == "malicious"), attack=r["attack"]); eps.append(cur)
    out = {"source": source, "host": hid, "totals": tot, "destinations": dsts, "services": svcs, "related_hosts": related, "inbound": inbound,
           "episodes": eps[-40:], "episodes_total": len(eps)}
    c.close(); return out

def research_list():
    out = []
    for k, s in SOURCES.items():
        if s["kind"] != "research": continue
        item = {"run": k, "label": s["label"], "available": s["path"].exists(), "cases": s["cases"]}
        if s["path"].exists():
            c = _conn(k); m = _meta(c); c.close(); item |= {x: m.get(x) for x in ("kind", "warning", "evidence_level", "evidence_note")}
        out.append(item)
    return {"runs": out, "reports": list(REPORTS)}

def research(run):
    if run not in SOURCES or SOURCES[run]["kind"] != "research": raise ApiError(404, f"unknown research run {run!r}")
    c = _conn(run); m = _meta(c); out = {"run": run, "label": SOURCES[run]["label"], "meta": m}
    if run == "cic-v4-dev":
        out["configs"] = [dict(r) for r in c.execute("SELECT * FROM configs ORDER BY run, rowid")]
        out["per_day"] = [dict(r) for r in c.execute("SELECT * FROM per_day ORDER BY run, rowid")]
        out["routes"] = [dict(r) for r in c.execute("SELECT * FROM routes ORDER BY run, rowid")]
    c.close(); return out

def report(name):
    f = REPORTS.get(name)
    if not f: raise ApiError(404, f"unknown report {name!r}; allowed: {', '.join(REPORTS)}")
    return {"name": name, "file": f, "markdown": (ROOT / "external_eval" / f).read_text()}

def handle(path, q):
    """Dispatch GET /api/... (new endpoints). Returns a JSON-serializable dict or raises ApiError."""
    q = {k: v[-1] if isinstance(v, list) else v for k, v in q.items()}
    parts = [p for p in path.split("/") if p][1:]          # drop 'api'
    if parts == ["sources"]: return {"sources": {k: {"label": v["label"], "kind": v["kind"], "cases": v["cases"], "available": v["path"].exists()} for k, v in SOURCES.items()}}
    if parts == ["research"]: return research_list()
    if len(parts) == 3 and parts[0] == "research" and parts[2] == "cases":
        if parts[1] not in SOURCES or SOURCES[parts[1]]["kind"] != "research": raise ApiError(404, "unknown research run")
        return cases(parts[1], q)
    if len(parts) == 2 and parts[0] == "research": return research(parts[1])
    if len(parts) == 2 and parts[0] == "reports": return report(parts[1])
    source = q.get("source")
    if not source: raise ApiError(400, "source is required (live, cic-v3, cic-v4-dev)")
    if source not in SOURCES: raise ApiError(400, f"unknown source {source[:40]!r}; allowed: {', '.join(SOURCES)}")
    if parts == ["overview"]: return overview(source)
    if parts == ["cases"]: return cases(source, q)
    if len(parts) == 2 and parts[0] == "cases":
        if not parts[1].isdigit(): raise ApiError(400, "case id must be a number")
        return case(source, int(parts[1]))
    if parts == ["agents"]: return agents(source)
    if parts == ["hosts"]: return hosts(source, q)
    if len(parts) == 2 and parts[0] == "hosts": return host(source, parts[1][:80], q)
    raise ApiError(404, "not found")
