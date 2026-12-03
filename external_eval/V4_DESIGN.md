# SOC Copilot v4 - design, fixed before the first development run (2026-12-03)

Status of datasets: CIC-IDS2017 (improved) = DEVELOPMENT for v4 (it was used to diagnose v3's failures).
No external validation of v4 exists yet. Any CIC-based v4 number is a development result and must be labeled so.
Every development run is appended to `v4_dev_runs.jsonl` (commit, switches, summary) so the number of iterations is visible.

Each change is a separate switch in `engine.V4` (all off = exact v3 behavior, checked on every run).

## V4-A  Host-role-aware baselines (fixes: one org-wide median for servers and laptops)
- A host's role = its most frequent (parent, process) pair in the recent org window (600 events). For CIC that is
  protocol + main destination port, e.g. tcp/svc:443 or udp/svc:53.
- Volume finding fires only if the host sent > 4x the median of OTHER hosts with the SAME role (same 4x as v3),
  and only when at least 3 other hosts share that role. With no meaningful peer group, there is no volume finding.

## V4-B  Persistent peer memory (fixes: novelty = forgotten after ~3.5 h)
- "No one else used this service" and "network new to the org" are checked against persistent tables of every
  (parent, process, host) and (network /16, host) ever seen, instead of the last 600 events.

## V4-C  Risk-weighted disagreement (fixes: every disagreement = analyst work)
Routing (after the unchanged untrusted-input rule):
1. 2+ agents say malicious -> Analyst review required: agents agree
2. triage risk >= 50 -> Analyst review required: high risk
3. watchdog signature match (alone) -> Analyst review required: signature match
4. triage risk >= 25 -> Analyst review required: medium risk
5. peer agent alone, 2+ findings -> Analyst review required (investigate): strong peer finding
6. peer agent alone, 1 finding, and the same host already has 2+ recorded weak findings in the previous 60 min
   -> Analyst review required (investigate): repeated weak findings
7. peer agent alone, 1 finding -> Recorded: weak isolated finding (evidence kept, NOT sent to analysts)
8. otherwise auto-closed
Scoring rule: "Recorded" counts as NOT escalated. An attack sitting in Recorded is a miss.
Responder acts only on cases sent to analysts.

## Parameters chosen a priori (not tuned): 3 peers per role, 4x volume, 60-minute window, 2 prior recorded findings.
Changing any of these after seeing development results must be logged in this file with the reason and date.
