# SOC Copilot v4 - DEVELOPMENT results on CIC-IDS2017 (improved)

> **Development, not validation.** CIC-IDS2017 was used to diagnose v3's failures, so v4 numbers here cannot show generalization. v4 needs a new held-out dataset before any claim is made.

Commit `f29090c` · development run #1 (all runs: `v4_dev_runs.jsonl`) · parameters a priori (V4_DESIGN.md) · Tuesday-Friday, 5786 cases · gate: all-off reproduces frozen v3 exactly.

| Configuration | Recall | Precision | FP rate | Sent to analysts | FP | FN | Recorded (not sent) | Attacks left in Recorded | Episodes caught | Median delay to escalation | Monday sent (benign) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| v3 (all off) | 70.5% | 6.6% | 26.4% | 1593 | 1488 | 44 | 0 | 0 | 21/25 | 0 min | 421 |
| V4-A role baselines | 59.7% | 6.0% | 24.6% | 1476 | 1387 | 60 | 0 | 0 | 19/25 | 0 min | 356 |
| V4-B persistent memory | 62.4% | 6.2% | 25.0% | 1503 | 1410 | 56 | 0 | 0 | 21/25 | 0 min | 419 |
| V4-C weighted disagreement | 58.4% | 7.3% | 19.6% | 1191 | 1104 | 62 | 402 | 18 | 21/25 | 0 min | 338 |
| V4 full (A+B+C) | 45.0% | 6.4% | 17.4% | 1048 | 981 | 82 | 338 | 10 | 19/25 | 0 min | 295 |

## Recall by attack (development)
| Attack | v3 (all off) | V4-A role baselines | V4-B persistent memory | V4-C weighted disagreement | V4 full (A+B+C) |
|---|---|---|---|---|---|
| Botnet (48) | 26 | 26 | 26 | 21 | 20 |
| SSH-Patator (15) | 13 | 10 | 13 | 11 | 10 |
| FTP-Patator (14) | 14 | 14 | 2 | 12 | 2 |
| Infiltration - Portscan (11) | 11 | 11 | 11 | 10 | 10 |
| Portscan (11) | 1 | 1 | 1 | 1 | 1 |
| Web Attack - Brute Force (9) | 8 | 0 | 8 | 6 | 0 |
| Infiltration (7) | 7 | 7 | 7 | 6 | 6 |
| DoS Slowloris (6) | 5 | 5 | 5 | 5 | 5 |
| DoS Slowhttptest (5) | 4 | 4 | 4 | 4 | 4 |
| DoS Hulk (5) | 5 | 5 | 5 | 5 | 5 |
| Heartbleed (5) | 5 | 5 | 5 | 3 | 3 |
| DDoS (5) | 4 | 0 | 4 | 2 | 0 |
| Web Attack - XSS (4) | 0 | 0 | 0 | 0 | 0 |
| DoS GoldenEye (2) | 2 | 1 | 2 | 1 | 1 |
| Web Attack - SQL Injection (2) | 0 | 0 | 0 | 0 | 0 |

## Why cases were sent to analysts (V4 full)
| Route | Cases |
|---|---|
| analyst review required: medium risk | 357 |
| analyst review required (investigate): strong peer finding | 299 |
| analyst review required (investigate): repeated weak findings | 277 |
| analyst review required: agents agree | 93 |
| analyst review required: high risk | 17 |
| analyst review required: signature match | 5 |

Scoring: 'Recorded' is not escalated; an attack in Recorded counts as a miss. Episode = consecutive malicious windows of one host and attack (gap <= 10 min).