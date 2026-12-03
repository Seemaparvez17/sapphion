# Audit of the CIC-IDS2017 (improved) run of frozen SOC Copilot v3
Generated 2026-12-03 12:48 · engine tag v3-frozen · calibration tag cic-calibration-frozen · results tag cic-results-v1
Reproducibility: re-running the frozen pipeline reproduced every committed per-day count exactly.

**Definitions.** One case = one source IP x 5-minute window (all flows that host started in that window). A case is *malicious* if it contains at least one flow labeled as an attack with Attempted Category = -1 ('Attempted' flows count as benign, per the dataset authors). *Escalated* = route is not auto-closed (sent for analyst review). TP = escalated & malicious; FP = escalated & benign; FN = auto-closed & malicious; TN = auto-closed & benign. Recall = TP/(TP+FN); Precision = TP/(TP+FP) = true-positive escalations / all escalations; FP rate = FP/(FP+TN).

## 1. Confusion matrix (Tuesday-Friday, whole system)
| | Malicious | Benign | Total |
|---|---|---|---|
| Escalated to analysts | **TP 105** | **FP 1488** | 1593 |
| Auto-closed | **FN 44** | **TN 4149** | 4193 |
| Total | 149 | 5637 | 5786 |

Recall 105/149 = 70.5% · Precision 105/1593 = 6.6% · FP rate 1488/5637 = 26.4% · Escalation rate 27.5%. Precision uses true-positive *escalations* only.

Low-impact actions agents took alone (Tue-Fri): 183, of which on benign cases: 161. (The `agent_actions` field in cicids2017_results.json is cumulative across days - a reporting quirk, not a per-day count.)

## 2. Each agent alone (Tuesday-Friday)
| | TP | FP | TN | FN | Recall | Precision | FP rate | Flagged |
|---|---|---|---|---|---|---|---|---|
| Triage (risk >= 50) | 26 | 78 | 5559 | 123 | 17.4% | 25.0% | 1.4% | 104 |
| Watchdog (signatures) | 28 | 25 | 5612 | 121 | 18.8% | 52.8% | 0.4% | 53 |
| Peer (org-wide rarity) | 90 | 1315 | 4322 | 59 | 60.4% | 6.4% | 23.3% | 1405 |
| Any agent says malicious | 95 | 1328 | 4309 | 54 | 63.8% | 6.7% | 23.6% | 1423 |
| Majority (2 of 3) | 31 | 73 | 5564 | 118 | 20.8% | 29.8% | 1.3% | 104 |
| Whole system (as deployed) | 105 | 1488 | 4149 | 44 | 70.5% | 6.6% | 26.4% | 1593 |

## 3. Escalations caused exclusively by disagreement
Routing order in v3: untrusted input -> agents disagree -> risk >= 50 -> risk >= 25 -> auto-close. A disagreement case is caused *exclusively* by disagreement when its risk is < 25 (otherwise risk alone would also have escalated it).
- Cases routed as 'agents disagree': 1388 (77 malicious).
- Of these, escalated **only** because of disagreement (risk < 25): **1121** = 70.4% of all escalations; 45 malicious, 1076 benign (precision 4.0%).
- Without the disagreement rule, recall would drop to 40.3% and FP to 412 cases (counterfactual on the same data; diagnostic only).

| Which agent(s) said malicious | Malicious | Benign |
|---|---|---|
| peer | 45 | 1076 |

## 4. Attack-category performance (malicious cases; recall of each decision maker)
| Attack | Cases | Distinct source hosts | System | Triage | Watchdog | Peer | Escalated only by disagreement |
|---|---|---|---|---|---|---|---|
| Botnet | 48 | 5 | 54.2% | 10.4% | 4.2% | 39.6% | 9 |
| SSH-Patator | 15 | 1 | 86.7% | 13.3% | 0.0% | 80.0% | 3 |
| FTP-Patator | 14 | 1 | 100.0% | 7.1% | 0.0% | 100.0% | 12 |
| Portscan | 11 | 1 | 9.1% | 0.0% | 0.0% | 9.1% | 0 |
| Infiltration - Portscan | 11 | 2 | 100.0% | 36.4% | 81.8% | 54.5% | 1 |
| Web Attack - Brute Force | 9 | 1 | 88.9% | 0.0% | 0.0% | 88.9% | 8 |
| Infiltration | 7 | 2 | 100.0% | 28.6% | 28.6% | 71.4% | 2 |
| DoS Slowloris | 6 | 1 | 83.3% | 83.3% | 83.3% | 83.3% | 0 |
| Heartbleed | 5 | 1 | 100.0% | 0.0% | 0.0% | 100.0% | 5 |
| DDoS | 5 | 1 | 80.0% | 0.0% | 0.0% | 80.0% | 4 |
| DoS Hulk | 5 | 1 | 100.0% | 80.0% | 100.0% | 100.0% | 0 |
| DoS Slowhttptest | 5 | 1 | 80.0% | 60.0% | 80.0% | 80.0% | 0 |
| Web Attack - XSS | 4 | 1 | 0.0% | 0.0% | 0.0% | 0.0% | 0 |
| Web Attack - SQL Injection | 2 | 1 | 0.0% | 0.0% | 0.0% | 0.0% | 0 |
| DoS GoldenEye | 2 | 1 | 100.0% | 0.0% | 50.0% | 100.0% | 1 |

Category counts are small (2-48 cases); a single case moves a category's recall by 2-50 points.

## 5. Daily performance
| Day | Cases | TP | FP | TN | FN | Recall | Precision | FP rate | Escalated | Disagreement-only escalations |
|---|---|---|---|---|---|---|---|---|---|---|
| Monday (calibration) | 1392 | 0 | 421 | 971 | 0 | n/a | 0.0% | 30.2% | 421 | 267 |
| Tuesday | 1514 | 27 | 345 | 1140 | 2 | 93.1% | 7.3% | 23.2% | 372 | 261 |
| Wednesday | 1473 | 21 | 396 | 1054 | 2 | 91.3% | 5.0% | 27.3% | 417 | 305 |
| Thursday | 1400 | 26 | 379 | 988 | 7 | 78.8% | 6.4% | 27.7% | 405 | 284 |
| Friday | 1399 | 31 | 368 | 967 | 33 | 48.4% | 7.8% | 27.6% | 399 | 271 |

## 6. First-seen destination analysis (diagnostic - not for tuning v4 on this dataset)
### 6a. What made the peer agent say 'malicious' (Tuesday-Friday)
| Peer finding(s) | Cases | Malicious | Benign | Precision |
|---|---|---|---|---|
| volume > 4x org median | 921 | 66 | 855 | 7.2% |
| rare service (port) org-wide + destination /16 new to org (engine view) | 361 | 2 | 359 | 0.6% |
| rare service (port) org-wide | 98 | 21 | 77 | 21.4% |
| destination /16 new to org (engine view) + volume > 4x org median | 24 | 1 | 23 | 4.2% |
| rare service (port) org-wide + volume > 4x org median | 1 | 0 | 1 | 0.0% |

Peer verdict rule in v3: malicious if a 'rare service' or 'volume' finding is present, or if two findings co-occur. A new-destination finding alone does not flip the verdict.

### 6b. Destination novelty vs maliciousness (all Tuesday-Friday cases; destination = most frequent Dst IP in the window)
| Indicator | Cases | Malicious | P(malicious \| indicator) | Share of all malicious cases |
|---|---|---|---|---|
| dst /16 first seen for this host (ever) | 201 | 5 | 2.5% | 3.4% |
| dst /16 first seen org-wide (ever, since Monday) | 85 | 2 | 2.4% | 1.3% |
| dst /16 seen org-wide before, but not by this host | 116 | 3 | 2.6% | 2.0% |
| dst /16 already contacted by >= 3 other hosts | 5037 | 143 | 2.8% | 96.0% |
| destination internal (RFC 1918) | 4990 | 140 | 2.8% | 94.0% |
| destination external | 796 | 9 | 1.1% | 6.0% |
| most frequent dst port is 53 (DNS) | 3412 | 50 | 1.5% | 33.6% |
| most frequent dst port >= 1024 | 131 | 10 | 7.6% | 6.7% |
| all cases (base rate) | 5786 | 149 | 2.6% | 100.0% |

### 6c. Mechanisms found
- **Short org memory.** The peer agent looks back only the last 600 events; in this dataset that covers a median of **3.5 hours** of traffic. Of 731 'destination new to the whole org' findings, **646 (88.4%)** were destinations the org *had* contacted earlier - the agent had forgotten them.
- **Rare service = most frequent destination port.** For client traffic the most frequent destination port is often a service like 443/80, but when it is a high or unusual port the 'no one else ran tcp -> svc:PORT' finding fires. Cases whose most frequent dst port is >= 1024 are listed in 6b.
- **DNS context:** the dataset has flow records only (no DNS query names or answers), so destination reputation or domain age cannot be checked. Port 53 is visible as a service only.
- **New vs suspicious:** compare P(malicious | indicator) with the base rate in 6b. An indicator is only useful if it is clearly above the base rate *and* covers a meaningful share of malicious cases.

## 7. Limitations, dependence and reproducibility
### Dependence between cases
- 149 malicious cases come from **7 source hosts**; the top host accounts for 84 (56.4%). Top malicious sources: 172.16.0.1 (84), 192.168.10.8 (21), 192.168.10.9 (13), 192.168.10.15 (12).
- Grouping consecutive malicious windows from the same host and attack (gap <= 10 min) gives **25 attack episodes**; **21 (84.0%)** had at least one window sent to analysts. Episode-level recall is a better estimate of 'incidents caught' than case-level recall, but episodes are still not independent (same attacker, same lab, scripted schedule).
- False positives are concentrated: 24 hosts produced 1488 FP cases; the top 5 hosts produced 815 (54.8%).
- Cases are therefore **not** independent trials; confidence intervals computed as if they were would be too narrow.
### Other limitations
- CIC-IDS2017 is a scripted 2017 lab capture with a fixed attack schedule and network; results may not transfer to other environments.
- The 5-minute source-host window is an evaluation choice, not an established incident unit; other window sizes would change every number.
- Many v3 signals cannot fire (new device, new country, privilege change, encoded PowerShell, LOLBins, prompt injection): this is a partial test of the system.
- Only the most frequent destination and port per window are passed to the agents; minority destinations in a window are invisible to them.
- Monday is both the calibration day and the baseline history; Monday's own FP rate is in-sample and not a test result.
### Reproducibility
- Engine: tag `v3-frozen`, commit `cb81cfa`, engine.py SHA-256 `15e40837a8e1ce30...`
- Adapter + calibration: tag `cic-calibration-frozen` (`external_eval/cic_eval.py`, `cicids2017_config.json`); results: tag `cic-results-v1`.
- Dataset: https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip (CICIDS2017_improved.zip, server Last-Modified 2023-04-27); SHA-256 per file in the config.
- Re-run: `python3 external_eval/cic_eval.py test` (results) and `python3 external_eval/cic_audit.py` (this audit; verifies it reproduces the committed counts).
- Case-level data: `cicids2017_cases.csv` (one row per case, all fields used above).