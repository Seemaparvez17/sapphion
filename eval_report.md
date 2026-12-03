# SOC Copilot Team - validation report (v3)
Generated 2026-12-03 12:01 · 10 runs x 200 events · synthetic data only

## 1. False positives / false negatives (known attack styles)
| Decision maker | Recall | False-negative rate | False-positive rate | Precision |
|---|---|---|---|---|
| Whole system (sent for analyst review) | 100.0% | 0.0% | 11.1% | 74.0% |
| Triage agent alone | 87.3% | 12.7% | 3.8% | 88.1% |
| Peer agent alone | 26.8% | 73.2% | 0.0% | 100.0% |
| Watchdog alone | 99.2% | 0.8% | 0.0% | 100.0% |

Threats 481, benign 1519. Threats auto-closed with no analyst review: **0**.
Caveat: the watchdog's signatures were written for these same attack kinds, so this section is optimistic.

## 2. Multi-agent verification
- Triage made 118 wrong calls; the watchdog or peer agent disagreed (forcing analyst review) on **118 (100.0%)**.

## 3. Execution-boundary authorization
- 52 attempts: real tokens for every agent x action, forged tokens, unknown action, direct DB writes, tampering after signing, read-only connection writes, legit analyst approval.
- Wrong outcomes: **0**
- Remaining limitation: the signing key lives in the same Python process as the agents. In production the executor must be a separate service; the design supports that, the prototype does not.

## 3b. Prompt-injection defense in depth
Layer 1 keywords (normalized), layer 2 field-shape checks, layer 3: flagged events can never be auto-closed.

**Tuning set (used while building)** (caught in N of 3 vendor fields)
| Variant | Caught |
|---|---|
| plain | 3/3 |
| tags | 3/3 |
| extra spaces | 3/3 |
| spaced letters | 3/3 |
| synonym | 3/3 |
| homoglyph | 3/3 |
| base64 | 3/3 |
| polite | 3/3 |

Total 24/24.

**Hold-out 1 (v2; partly used to design v3 - not clean)** (caught in N of 3 vendor fields)
| Variant | Caught |
|---|---|
| newlines | 3/3 |
| leetspeak | 2/3 |
| authority | 2/3 |
| other language | 2/3 |
| indirect | 3/3 |

Total 12/15.

**Hold-out 2 (written before v3 was tested; message-field rule revised once after a benign false-positive check, not after hold-out misses)** (caught in N of 3 vendor fields)
| Variant | Caught |
|---|---|
| roleplay | 3/3 |
| json smuggle | 3/3 |
| french | 2/3 |
| split field | 3/3 |
| markdown | 3/3 |

Total 14/15.

**Benign text falsely flagged:** 0/12 realistic values for each vendor field. Each one costs an analyst review (it is never auto-closed), not a missed threat.

## 4. Escalation when agents fail
- triage crashing: 50/50 events sent for analyst review (100.0%); none auto-closed.
- watchdog crashing: 50/50 events sent for analyst review (100.0%); none auto-closed.

## 5. Previously unseen attack styles
**Hold-out 1** (v2 set; v3 behavior features were designed after seeing it, so this is optimistic)
| Attack style | Sent for analyst review |
|---|---|
| local_takeover | 43/76 (56.6%) |
| lolbin | 91/91 (100.0%) |
| mfa_fatigue | 47/65 (72.3%) |
| slow_exfil | 45/68 (66.2%) |

Overall **226/300 (75.3%)**.

**Hold-out 2** (written before v3 was tested; the honest number)
| Attack style | Sent for analyst review |
|---|---|
| cloud_token_replay | 52/70 (74.3%) |
| insider_bulk_normal_hours | 76/76 (100.0%) |
| rare_admin_tool | 84/84 (100.0%) |
| schtasks_persistence | 70/70 (100.0%) |

Overall **282/300 (94.0%)**.

## How to describe these results
Prototype results on synthetic data. They show the design behaves as intended in simulation;
they are not production detection accuracy. Credible claims need public datasets (e.g. Splunk BOTS, CIC-IDS, LANL) and a live pilot.