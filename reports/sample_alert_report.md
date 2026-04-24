# SOC L1 Investigation Report

## Dataset Overview
- Total events: 15
- Total alerts: 4
- Hosts assessed: 3

## Alerts
- [MEDIUM] SOC-001 Multiple Failed Logons From One Source | WS-17 | 2026-04-18T08:00:01 | 5 failed logons for j.smirnov from 185.188.10.44 on WS-17 within 10 minutes. | MITRE T1110
- [HIGH] SOC-002 Suspicious PowerShell Command Line | WS-17 | 2026-04-18T08:09:11 | PowerShell command line on WS-17 for user j.smirnov matched suspicious patterns. | MITRE T1059.001
- [HIGH] SOC-003 Registry Run Key Persistence | WS-17 | 2026-04-18T08:10:05 | Registry autorun persistence observed on WS-17 for user j.smirnov. | MITRE T1547.001
- [HIGH] SOC-002 Suspicious PowerShell Command Line | WS-31 | 2026-04-18T10:10:00 | PowerShell command line on WS-31 for user m.petrova matched suspicious patterns. | MITRE T1059.001

## Host Assessments
### WS-17 | verdict=true_positive | score=185 | escalation=Escalate to L2 / IR and isolate the host

Observations:
- Multiple related alerts formed a single attack chain on the same host.
- Successful logon from an external source followed alert activity.
- PowerShell or related process connected to an external suspicious destination.
- Persistence was created via a registry Run key modification.
- Suspicious scripting was unsigned and lacked trusted publisher context.

Triggered alerts:
- SOC-001 [medium] confidence=medium lines=[1, 2, 3, 4, 5]
- SOC-002 [high] confidence=medium lines=[7]
- SOC-003 [high] confidence=high lines=[8]

Timeline:
- 2026-04-18T08:00:01 line 1: Failed network logon for j.smirnov from 185.188.10.44.
- 2026-04-18T08:01:10 line 2: Failed network logon for j.smirnov from 185.188.10.44.
- 2026-04-18T08:02:19 line 3: Failed network logon for j.smirnov from 185.188.10.44.
- 2026-04-18T08:03:04 line 4: Failed network logon for j.smirnov from 185.188.10.44.
- 2026-04-18T08:04:42 line 5: Failed network logon for j.smirnov from 185.188.10.44.
- 2026-04-18T08:06:18 line 6: Successful network logon for j.smirnov from 185.188.10.44 after repeated failures.
- 2026-04-18T08:09:11 line 7: Encoded PowerShell launched by explorer.exe for j.smirnov.
- 2026-04-18T08:10:05 line 8: Autorun registry key created for hidden PowerShell persistence.
- 2026-04-18T08:15:22 line 9: PowerShell connected to external suspicious infrastructure over 443.

Recommended actions:
- Isolate the endpoint from the network.
- Reset or disable affected user credentials.
- Collect process tree, autoruns, and volatile evidence.
- Escalate with timeline and evidence references.

### WS-31 | verdict=needs_investigation | score=75 | escalation=Escalate if the user cannot validate the activity

Observations:
- Host reached an uncommon external domain that still needs validation.
- An unusual parent process spawned PowerShell, which is often worth escalation review.
- Suspicious scripting was unsigned and lacked trusted publisher context.

Triggered alerts:
- SOC-002 [high] confidence=medium lines=[13]

Timeline:
- 2026-04-18T10:10:00 line 13: Word spawned PowerShell to download a remote file.
- 2026-04-18T10:11:45 line 14: Interactive logon for m.petrova from workstation console.
- 2026-04-18T10:14:00 line 15: PowerShell reached a newly observed external domain over HTTPS.

Recommended actions:
- Validate the user and business context for the execution.
- Review process lineage and any outbound connections.
- Check if the script path, hash, and signer are expected.
- Escalate if additional suspicious context appears.

### IT-ADMIN-01 | verdict=benign_admin_activity | score=0 | escalation=No escalation required

Observations:
- No alert-worthy activity identified.

Triggered alerts:
- None

Timeline:
- 2026-04-18T09:02:00 line 10: Helpdesk admin launched signed daily service check script.
- 2026-04-18T09:03:00 line 11: Successful administrator logon from jump host 10.10.0.20.
- 2026-04-18T09:04:30 line 12: Service inventory completed successfully with no errors.

Recommended actions:
- Keep monitoring and preserve the dataset for tuning.

## Analyst Summary
- True positive hosts: WS-17
- Needs investigation: WS-31
- Benign admin activity: IT-ADMIN-01
