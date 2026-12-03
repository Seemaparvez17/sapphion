# SAPPHION (prototype)

*Formerly "SOC Copilot Team". Research records in `external_eval/` keep the old name because they are frozen artifacts.*

A security operations team where **AI agents and hired human analysts work as one team**.

| Member | Job |
|---|---|
| Triage agent | Scores each login/process event against that user's own 14-day baseline (anomaly detection) |
| Explainer agent | Says in plain English why it was flagged, maps it to MITRE ATT&CK, suggests the next step |
| Watchdog agent | Re-checks independently with signature rules and never sees the triage weights. **Nobody grades their own work**: if the two agents disagree, a human decides |
| Human analysts | "Hired" into the team; cases route to them by skill (identity, PowerShell, exfiltration...). Their verdicts retrain the triage agent |

## Differentiators built in (v2)
- **Risk-adaptive autonomy**: every response action has an impact level; the responder agent may run only low-impact actions on its own (confidence >= 65%); medium/high wait for human approval.
- **Independent verification**: the watchdog never sees triage weights and writes a challenge when it disagrees; confidence reflects agreement.
- **Evidence-based escalation**: each human case carries an evidence packet - baseline vs now, timeline, signals, watchdog signatures, confidence, raw vendor event, recommended actions.
- **Agent security**: Agent Guard scans log fields for prompt injection and checks every agent action against its permissions. "Run red-team test" attacks the agents; see the Agent security tab.
- **Vendor-independent**: Splunk-, CrowdStrike- and Okta-style events are normalized by adapters into one schema.

Impact dashboard: alerts auto-closed, analyst minutes saved, agent-human agreement, disputes caught by the watchdog.

## v3 (2026-12-03)
- **Execution-boundary authorization**: agents hold signed tokens; only the executor can sign an action; the actuator (the code that would touch the firewall/IdP/EDR) re-verifies signature + policy at execution time. Rows written straight into the database, forged tokens and rows tampered after signing are refused. Agents can use read-only DB connections (`engine.db(readonly=True)`). Limitation: in the prototype the signing key is in the same process; in production the executor is a separate service.
- **Behavioral detection + multi-agent verification**: triage adds new device + new network, auth bursts, data-transfer trends, built-in Windows tools (LOLBins), rare parent->child process chains, and a bonus when several weak signals line up. A new **peer agent** compares each event with the whole organization. Any disagreement among triage / peer / watchdog means "Analyst review required".
- **Prompt-injection defense in depth**: L1 normalized keywords; L2 field-shape checks (a user-agent or tag field should not contain sentences; a log message should not address a reader); L3 consequence limit - flagged events are never auto-closed and the responder may not act alone on them.
- **Analyst feedback / Analyst override**: an analyst verdict that contradicts the agents is marked as an override and retrains triage more strongly.
- `holdout2.py`: a second hold-out set written before v3 was tested. Never tune against it.

## Interface (2026-12-03)
Multi-view SOC workspace, still `python3 app.py` with no build step (plain JavaScript modules, standard-library Python):
Command Center · Alert Center · Agent Workspace · Threat Explorer · Investigations · Research Analytics.
- `api.py`: read-only API (`/api/overview`, `/api/cases`, `/api/cases/{id}`, `/api/agents`, `/api/hosts`, `/api/hosts/{id}`, `/api/research`, `/api/research/{run}`, `/api/reports/{name}`).
  Every request names its source: `live`, `cic-v3` (frozen evaluation) or `cic-v4-dev` (development metrics only). It never imports the engine.
- `research_data/build_snapshots.py`: builds read-only snapshot databases from committed evaluation files (never re-runs the engine; aborts if counts differ).
- Analyst feedback, overrides and response approvals work only in live mode; the server refuses them for research sources.
- `python3 tests/verify_interface.py` (with the app running): 26 acceptance checks.

## Run
Needs only Python 3.10+ (no installs, no internet, no build step).
```
git clone https://github.com/Seemaparvez17/sapphion.git
cd sapphion
python3 app.py          # then open http://127.0.0.1:8765
python3 app.py --reset  # start over with fresh synthetic data
```
It runs only on your own computer. Live mode uses synthetic data; research mode shows read-only results from the public CIC-IDS2017 dataset.
The first start builds the research snapshots from committed files (a few seconds).

## Testing guide (about 10 minutes)
1. **Command Center** (Live demo): click **▶ Stream live events** and watch alerts arrive. Click any number or pipeline stage to open those cases.
2. **Investigations**: open a case. Can you tell why it was sent to an analyst and what each agent found? Mark it **Real threat** or **False alarm**.
3. **Agent Workspace**: hire an analyst; run the **red-team test** from the Command Center and see what the agents refused.
4. **Threat Explorer**: click a host, then a node in its relationship graph.
5. Switch **Data source** to *CIC-IDS2017 · frozen v3 evaluation* and look at **Research Analytics**.

**Feedback:** open an issue (Issues → New issue → *Tester feedback*). Most useful: what confused you, what you expected a click to do, anything that looked wrong, and what you'd want from a tool like this.

## Status
Prototype for learning and research - not hosted, no customers, no revenue (F-1: check with ISSS before any pilot or sales).

## Next ideas
- Swap synthetic events for a public dataset (e.g. Splunk BOTS, CIC-IDS) - research use only
- LLM explainer (Claude) for richer write-ups, with the watchdog still independent
- Real analyst marketplace: profiles, ratings, pay per case

## Validation
`python3 eval.py` runs the test suite on a throwaway database and writes `eval_report.md`:
false-positive/false-negative rates at scale, whether the watchdog catches triage mistakes, permission-bypass attempts,
prompt-injection variants (including a hold-out set never used for tuning), escalation when agents crash, and unseen attack styles.
Describe results as **prototype results on synthetic data**, not production detection accuracy.
