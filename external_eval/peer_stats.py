"""Is the v3 peer agent's evidence better than the base rate? Host-clustered bootstrap (cases are not independent).
Uses cicids2017_cases.csv from the frozen v3 audit (Tuesday-Friday). Development-set statistics."""
import csv, random
from pathlib import Path
rows = [r for r in csv.DictReader(open(Path(__file__).with_name("cicids2017_cases.csv"))) if r["day"] != "monday"]
def stats(R, flag):
    f = [r for r in R if r[flag] == "True"]; mal = sum(r["truth"] == "malicious" for r in R); fm = sum(r["truth"] == "malicious" for r in f)
    base = mal / len(R) if R else 0; prec = fm / len(f) if f else 0
    return prec, base, (prec / base if base else float("nan")), fm, len(f), mal
hosts = sorted({r["src"] for r in rows}); by = {h: [r for r in rows if r["src"] == h] for h in hosts}
out = ["# Peer-agent discrimination (v3, CIC-IDS2017 Tuesday-Friday, development data)", "",
       "Lift = precision of the agent's 'malicious' verdict / base rate of attack cases. Lift 1 = no better than flagging at random.",
       "95% intervals: bootstrap resampling whole source hosts (2,000 resamples), because cases from the same host are correlated.", "",
       "| Agent | Flagged | Attacks among flagged | Precision | Base rate | Lift | 95% CI of lift (host bootstrap) |", "|---|---|---|---|---|---|---|"]
random.seed(0)
for name, flag in (("Peer", "peer"), ("Triage", "tri"), ("Watchdog", "wd")):
    prec, base, lift, fm, nf, mal = stats(rows, flag); boot = []
    for _ in range(2000):
        R = [r for h in random.choices(hosts, k=len(hosts)) for r in by[h]]; l = stats(R, flag)[2]
        if l == l: boot.append(l)
    boot.sort(); lo, hi = boot[int(0.025 * len(boot))], boot[int(0.975 * len(boot)) - 1]
    out.append(f"| {name} | {nf} | {fm} | {100*prec:.1f}% | {100*base:.1f}% | {lift:.2f}x | {lo:.2f}x - {hi:.2f}x |")
out += ["", f"Only {len(hosts)} source hosts and 7 attacking hosts: intervals are wide and should be read as rough. "
        "This shows enrichment over the base rate, not operationally useful precision."]
Path(__file__).with_name("peer_stats.md").write_text("\n".join(out)); print("\n".join(out))
