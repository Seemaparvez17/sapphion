# Reproducing the SOC Copilot v3 CIC-IDS2017 evaluation and audit

Needs: Python 3.10+ (standard library only), git, about 1.2 GB disk.

1. Get the code at the frozen tags:
   `git clone soc-copilot_v3_cic_audit.bundle soc-copilot && cd soc-copilot && git checkout cic-audit-v1`
   Tags: `v3-frozen` (engine as tested), `cic-calibration-frozen` (adapter + Monday thresholds, committed before any test day was read),
   `cic-results-v1` (results), `cic-audit-v1` (audit).
2. Get the data: https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip
   Unzip into `../datasets/cicids2017_improved/` (next to the repo folder). Check every file against `files_sha256` in
   `external_eval/cicids2017_config.json` (`shasum -a 256 *.csv`). If any checksum differs, stop: it is a different dataset.
3. Run:
   - `python3 external_eval/cic_eval.py test` -> must print the per-day counts below
   - `python3 external_eval/cic_audit.py` -> re-runs the pipeline, refuses to continue if any count differs, writes `cicids2017_audit.md`

Expected (Tuesday-Friday): 5,786 cases · TP 105 · FP 1,488 · TN 4,149 · FN 44 · 1,593 escalated · 1,388 "agents disagree"
(1,121 escalated only by disagreement). Monday (calibration, not a test result): 1,392 cases, 421 escalated.

The run is deterministic: no random choices affect routing (the executor's random signing key does not change any decision).
