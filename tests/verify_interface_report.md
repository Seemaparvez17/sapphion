# Interface acceptance checks

- PASS No build step (no package.json / node_modules; ES modules served directly)
- PASS Static modules served — text/javascript; charset=utf-8
- PASS Research overview = committed Tue-Fri counts — {'tp': 105, 'fp': 1488, 'tn': 4149, 'fn': 44, 'escalated': 1593, 'disagree': 1388}
- PASS Per-day counts via filters match committed (monday) — {'tp': 0, 'fp': 421, 'tn': 971, 'fn': 0}
- PASS Per-day counts via filters match committed (tuesday) — {'tp': 27, 'fp': 345, 'tn': 1140, 'fn': 2}
- PASS Per-day counts via filters match committed (wednesday) — {'tp': 21, 'fp': 396, 'tn': 1054, 'fn': 2}
- PASS Per-day counts via filters match committed (thursday) — {'tp': 26, 'fp': 379, 'tn': 988, 'fn': 7}
- PASS Per-day counts via filters match committed (friday) — {'tp': 31, 'fp': 368, 'tn': 967, 'fn': 33}
- PASS v4 development configs match the committed run log — 5 configs
- PASS Escalated filter = 1,593 and pages don't overlap
- PASS page_size is bounded (100)
- PASS Invalid filters rejected
- PASS Peer-only pattern filter matches the audit (1,121 disagreement-only + others) — 1308
- PASS Research case drill-down has agents, agreement, reason, timeline, evidence level
- PASS Host drill-down (172.16.0.1: 84 attack cases incl. all days)
- PASS Config-only source refuses case listing with a clear message
- PASS Path traversal never returns a file — [404, 404, 404, 400, 400]
- PASS POST decide on research source refused (403)
- PASS POST approve on research source refused (403)
- PASS Snapshot files are read-only on disk (0444)
- PASS Snapshots unchanged by this test run
- PASS Simulator still works (live cases +20)
- PASS Live analyst feedback recorded and marked as override when it contradicts the agents
- PASS Every research run carries a warning and evidence level
- PASS UI shows source badge + research banner + development warning
- PASS Default engine (v4 switches off) reproduces frozen v3 CIC counts — OK

26/26 passed
