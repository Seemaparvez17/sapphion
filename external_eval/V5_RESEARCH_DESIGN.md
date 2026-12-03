# SOC Copilot v5 - research design (written 2026-12-03, before any v5 code)

## Where we are
| Version | Contribution | Status |
|---|---|---|
| v3 | Multi-agent security triage | Frozen (`v3-frozen`), default app behavior, CIC-IDS2017 audit complete |
| v4 | Evaluation of contextual baselines (A), persistent memory (B), weighted disagreement (C) | Closed (`v4-closed`): fewer escalations, but fewer attacks caught; precision unchanged (6.0-7.3%) |
| v5 | Temporal evidence aggregation and correlated threat assessment | This document |

What v4 taught us:
- The peer agent's evidence is weak but real: lift 2.49x over the 2.6% base rate (95% host-bootstrap CI 1.27-3.76x, `peer_stats.md`).
  Triage 9.7x, watchdog 20.5x, but each alone catches under 20% of attack cases.
- Escalation rules only move along one trade-off curve; they don't improve discrimination.
- At **episode** level, v4-C kept v3's 21/25 episodes with 402 fewer analyst cases. The window may be the wrong unit.
- v3's "forgetting" accidentally re-flagged repeated attacks (FTP-Patator 14 -> 2 with persistent memory). Repetition carries information that v3 only captured by accident.

## Central hypothesis
An observation that is weak in isolation can become meaningful together with related observations over time,
**if** those observations add genuinely new, correlated evidence rather than repeating the same alert.

## The four questions, with criteria fixed now
| # | Question | Measured by | Counts as "yes" (development) |
|---|---|---|---|
| Q1 | Does episode-level aggregation improve attack discrimination? | Precision of analyst alerts at matched episode recall; ranking quality of the episode score (episode-level precision-recall curve) | v5 beats **both** v3 and the grouping-only control (below) at the same episode recall |
| Q2 | Can repeated attack signals be kept without artificial memory expiry? | FTP-Patator, SSH-Patator and Web Brute Force episodes with persistent memory ON | The episodes v3 caught are still caught by v5 with persistent memory |
| Q3 | Can false alarms drop without losing episode recall? | False-alarm alerts sent to analysts at episode recall >= v3 (21/25) | Fewer false-alarm alerts than v3 **and** than the grouping-only control |
| Q4 | Can the system explain what drove its assessment? | Share of escalations listing every contributing observation (time, agent, finding, weight) and every observation discounted as a repeat | 100% of escalations; manual check of 20 random escalations finds no missing or invented evidence |

**Power warning:** CIC-IDS2017 has 25 attack episodes from 7 attacking hosts. A difference of 1-2 episodes is noise.
CIC can show direction and expose mechanisms; it cannot establish significance or generalization.

## Design (v5 = one switch, `engine.V5`; off = exact v3 behavior, checked every run)
1. **Episode tracker (causal, online).** Per host, open an episode at the first non-benign observation; close it after 30 minutes
   with no new observation. Only past and present data are used (no look-ahead).
2. **Observations, not alerts.** Every window still runs all agents (triage, watchdog, peer, explainer). Each finding becomes
   an observation with a type (e.g. `peer:rare_service`, `peer:volume`, `triage:failed_logins`, `watchdog:T1110`).
3. **Novelty-weighted evidence.** Within an episode:
   - a new observation **type** adds full weight;
   - the same type with a new target (new destination or service) adds half weight;
   - an exact repeat (same type, same target) adds a diminishing persistence weight (1/2, 1/4, 1/8 ...), so repetition counts
     a little but can never manufacture a strong case by itself.
4. **Correlation.** Evidence from **different agents** (independent views) counts more than several findings from one agent.
   Episode score = sum of novelty-weighted evidence, with a bonus only when at least two different agents contribute.
5. **Escalation.** One analyst alert per episode when the episode score crosses the threshold; later windows update the
   same alert (no new alert). Untrusted-input and signature-match rules from v3 still escalate immediately (safety floor).
6. **Memory.** Persistent org memory (v4-B) for novelty; persistence inside an episode replaces v3's accidental forgetting.
7. **Explanation.** Each alert carries its evidence ledger: every observation, its weight, and why it was discounted.

Weights and thresholds are fixed a priori (full = 1, new target = 0.5, repeat = 0.5^n, cross-agent bonus = 1, episode gap = 30 min).
The escalation threshold is **not** tuned: results are reported as a curve over all thresholds, plus one operating point chosen
on Monday (benign) only: the threshold that sends at most as many Monday alerts as v3 sent Monday windows, grouped into episodes.

## Controls (to know what actually helped)
| Configuration | Purpose |
|---|---|
| v3 | Baseline (frozen behavior) |
| v3 + grouping only | v3's alerts merged into host episodes with the same 30-minute gap, without any evidence aggregation. **Separates "fewer alerts because they're grouped" from "better decisions because evidence is combined."** |
| v5 without novelty weighting | Every observation counts fully: tests whether the novelty rule matters |
| v5 without cross-agent bonus | Tests whether correlation across agents matters |
| v5 full | The hypothesis |

## Metrics (all on Tuesday-Friday, labeled DEVELOPMENT)
- Attack episodes caught (primary), attack cases caught, false-alarm analyst alerts, total analyst alerts
- Precision of analyst alerts; episode-level precision-recall curve
- Time from first malicious window to the alert
- Per-attack-category episodes caught
- Host-clustered bootstrap intervals for every ratio

## Guardrails
- CIC-IDS2017 is development data for v5. No v5 result is called validation. External validation needs a new held-out dataset
  (LANL postponed; candidates to be chosen and frozen before any v5 tuning that uses them).
- Every development run is logged in `v5_dev_runs.jsonl` with commit and parameters. **At most 5 development runs** before freezing
  v5; changing any a-priori parameter must be recorded here with date and reason.
- v3 stays the default application behavior until v5 passes a properly designed evaluation on held-out data.
