# SOC Copilot v3 (frozen) on CIC-IDS2017 (improved) - external validation
Run 2026-12-03 12:39 · engine `cb81cfa` (tag v3-frozen) · config v1.0 · unit = one source host x 5-minute window

**Scope:** network-level detection, peer-agent disagreement and analyst escalation only. No users, devices, processes, geography or login outcomes exist in this dataset, so identity-based behavioral detection is not evaluated.

## Tuesday-Friday (test days, run once)
| Day | Windows | TP | FP | TN | FN | Recall | Precision | FP rate | Sent to analysts | Agents disagree |
|---|---|---|---|---|---|---|---|---|---|---|
| Tuesday | 1514 | 27 | 345 | 1140 | 2 | 93.1% | 7.3% | 23.2% | 372 | 322 |
| Wednesday | 1473 | 21 | 396 | 1054 | 2 | 91.3% | 5.0% | 27.3% | 417 | 358 |
| Thursday | 1400 | 26 | 379 | 988 | 7 | 78.8% | 6.4% | 27.7% | 405 | 368 |
| Friday | 1399 | 31 | 368 | 967 | 33 | 48.4% | 7.8% | 27.6% | 399 | 340 |
| Total | 5786 | 105 | 1488 | 4149 | 44 | 70.5% | 6.6% | 26.4% | 1593 | 1388 |

Monday (calibration day, benign baseline): 1392 windows, 421 sent to analysts (FP rate 30.2%). Not part of the test result.

## Each agent alone (Tuesday-Friday)
| Agent | Recall | Precision | FP rate |
|---|---|---|---|
| triage | 17.4% | 25.0% | 1.4% |
| watchdog | 18.8% | 52.8% | 0.4% |
| peer | 60.4% | 6.4% | 23.3% |

## Recall by attack (windows sent to analysts / malicious windows)
| Attack | Sent to analysts |
|---|---|
| Botnet | 26/48 (54.2%) |
| SSH-Patator | 13/15 (86.7%) |
| FTP-Patator | 14/14 (100.0%) |
| Infiltration - Portscan | 11/11 (100.0%) |
| Portscan | 1/11 (9.1%) |
| Web Attack - Brute Force | 8/9 (88.9%) |
| Infiltration | 7/7 (100.0%) |
| DoS Slowloris | 5/6 (83.3%) |
| DoS Slowhttptest | 4/5 (80.0%) |
| DoS Hulk | 5/5 (100.0%) |
| Heartbleed | 5/5 (100.0%) |
| DDoS | 4/5 (80.0%) |
| Web Attack - XSS | 0/4 (0.0%) |
| DoS GoldenEye | 2/2 (100.0%) |
| Web Attack - SQL Injection | 0/2 (0.0%) |

## Limits
- Original CIC-IDS2017 is lab traffic from 2017; the improved release fixes known labeling/flow errors but it is still a lab dataset.
- The unit is a host-window, not a flow: one malicious flow makes the whole window malicious. Flow-level numbers in other papers are not comparable.
- Several v3 signals cannot fire here (new device, new country, privilege change, encoded PowerShell, LOLBins, injection). This tests a subset of the system.
- Thresholds and mapping were fixed before the test days were read; nothing was changed after seeing these results.

Machine-readable results: `cicids2017_results.json`.