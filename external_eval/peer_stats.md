# Peer-agent discrimination (v3, CIC-IDS2017 Tuesday-Friday, development data)

Lift = precision of the agent's 'malicious' verdict / base rate of attack cases. Lift 1 = no better than flagging at random.
95% intervals: bootstrap resampling whole source hosts (2,000 resamples), because cases from the same host are correlated.

| Agent | Flagged | Attacks among flagged | Precision | Base rate | Lift | 95% CI of lift (host bootstrap) |
|---|---|---|---|---|---|---|
| Peer | 1405 | 90 | 6.4% | 2.6% | 2.49x | 1.27x - 3.76x |
| Triage | 104 | 26 | 25.0% | 2.6% | 9.71x | 6.12x - 15.19x |
| Watchdog | 53 | 28 | 52.8% | 2.6% | 20.52x | 6.22x - 43.39x |

Only 131 source hosts and 7 attacking hosts: intervals are wide and should be read as rough. This shows enrichment over the base rate, not operationally useful precision.