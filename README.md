# SOC L1 Investigation Lab

Portfolio project for Windows event triage, alert correlation, and analyst verdicting.

This repository simulates how a `SOC L1` analyst can move from raw events to a decision:

- `true_positive`
- `needs_investigation`
- `benign_admin_activity`

The goal is not only to detect suspicious strings, but to show how context changes the outcome of an alert.

## Project Goal

Build a small investigation lab that:

- reads Windows Security and Sysmon-style events from `jsonl`
- applies detection rules and simple tuning
- correlates related alerts on the same host
- scores host risk using surrounding context
- produces a readable investigation report with verdict and next steps

## Skills Demonstrated

- Windows Security and Sysmon event analysis
- basic detection engineering
- alert correlation
- triage decision-making
- false positive reduction with allowlists
- incident prioritization
- timeline-based investigation
- analyst reporting and escalation notes

## How It Works

1. `src/analyze.py` loads events from `data/windows_events.jsonl`.
2. Rules from `rules/detection_rules.json` detect failed logons, suspicious PowerShell, and persistence.
3. Alerts are grouped by host and checked for related activity in the same time window.
4. The analyzer adds context such as external logons, unusual parent processes, unsigned scripts, suspicious outbound traffic, and allowlisted admin activity.
5. Each host receives a risk score, a verdict, and recommended analyst actions.
6. A report is written to `reports/sample_alert_report.md`.

## Investigation Outcomes

### `WS-17`

Attack chain:

- repeated failed logons from an external IP
- successful logon from the same source
- encoded PowerShell
- registry `Run` key persistence
- suspicious outbound connection

Expected verdict: `true_positive`

### `WS-31`

Suspicious chain with incomplete confirmation:

- `WinWord` spawns PowerShell
- PowerShell downloads remote content
- external domain is contacted
- no persistence or credential abuse is confirmed

Expected verdict: `needs_investigation`

### `IT-ADMIN-01`

Expected maintenance case:

- helpdesk admin launches a signed script
- execution occurs on an allowlisted admin host
- no malicious follow-up behavior appears

Expected verdict: `benign_admin_activity`

## Sample Output

```text
True positive hosts: WS-17
Needs investigation: WS-31
Benign admin activity: IT-ADMIN-01
```

Full generated report: [reports/sample_alert_report.md](C:\Users\kusakabe\Documents\New project\reports\sample_alert_report.md)

## Repository Structure

- `data/windows_events.jsonl` - multi-case dataset with malicious and benign activity
- `rules/detection_rules.json` - detections, MITRE mappings, allowlists, and heuristics
- `src/analyze.py` - detection, scoring, correlation, and report generation
- `docs/triage_playbook.md` - how an L1 analyst should reason about each verdict
- `reports/sample_alert_report.md` - generated investigation output

## Run Locally

```powershell
python .\src\analyze.py
```

Optional custom paths:

```powershell
python .\src\analyze.py --events .\data\windows_events.jsonl --rules .\rules\detection_rules.json --output .\reports\sample_alert_report.md
```

## Why This Project Is Useful For SOC L1

This repository is designed to show the difference between:

- a raw alert
- an investigated alert
- a documented analyst decision

That matters because real `SOC L1` work is not just about seeing a match. It is about deciding whether to escalate, tune, or close the case with a defensible reason.

## What I Learned

- Single-event detections are weak without host context.
- Parent process, signer status, network behavior, and authentication flow often matter more than one keyword.
- Allowlists are useful, but they should explain why something is normal instead of blindly hiding alerts.
- `needs_investigation` is a valid analyst outcome and often the correct one when evidence is incomplete.

## Good Interview Talking Points

- Why `WS-17` should be escalated immediately
- Why `WS-31` is suspicious but not yet fully confirmed
- Why `IT-ADMIN-01` should be closed with tuning notes
- Which data sources are still missing compared to a real SOC
- How this logic could be translated into Splunk, Elastic, Sentinel, or Wazuh
