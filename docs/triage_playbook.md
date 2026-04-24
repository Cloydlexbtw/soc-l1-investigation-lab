# SOC L1 Triage Playbook

## Verdict: `true_positive`

Use when:

- several related alerts appear on the same host
- authentication abuse is followed by suspicious execution
- persistence or suspicious outbound traffic confirms attacker follow-through

Actions:

- isolate the endpoint
- reset the affected credentials
- preserve timeline, command line, and network indicators
- escalate to L2 / IR with evidence references

## Verdict: `needs_investigation`

Use when:

- behavior is suspicious but not fully confirmed
- execution context is unusual, but persistence or credential abuse is missing
- the analyst still needs user validation or additional telemetry

Actions:

- validate whether the user expected the activity
- review parent process, signer, script path, and destination
- check follow-on events like autoruns, new services, or scheduled tasks
- escalate only if more malicious context appears

## Verdict: `benign_admin_activity`

Use when:

- the activity matches a known admin user or maintenance host
- script name, signer, and path are expected
- there is no suspicious follow-up behavior

Actions:

- document why the activity is expected
- add tuning notes or allowlist guidance
- keep the example as analyst training material

## Questions A Strong L1 Analyst Should Ask

- Is the source IP internal, external, or already known from threat intel?
- Did the user confirm they launched the script or command?
- Does the parent process make sense for the user workflow?
- Is the binary signed and is the signer expected?
- Did the host create persistence or contact suspicious infrastructure afterward?
