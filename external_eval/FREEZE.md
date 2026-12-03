# External validation - freeze record

Rules (agreed 2026-12-03):
1. SOC Copilot v3 is frozen: no change to detection logic, thresholds or agent behavior after the external test begins.
   The frozen version is the Git commit tagged `v3-frozen`. Any later change gets a new tag and does not count toward this evaluation.
2. CIC-IDS2017 is a limited external validation: network-level detection, peer-agent disagreement and analyst escalation only.
   Not identity-based behavioral detection (the dataset has no users, devices, processes or login hours).
3. Calibration uses Monday (benign) traffic only. Thresholds are written to `cicids2017_config.json` and committed
   BEFORE Tuesday-Friday is loaded. Tuesday-Friday is run once.
4. LANL authentication data is the next evaluation.

Recorded per run: dataset version + source + file checksums, feature mapping, Monday thresholds, Git commit,
Tuesday-Friday results (FP, FN, precision, recall), analyst-escalation and agent-disagreement counts.
