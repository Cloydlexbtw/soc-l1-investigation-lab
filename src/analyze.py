from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


SEVERITY_SCORE = {
    "low": 10,
    "medium": 25,
    "high": 40,
    "critical": 60,
}


VERDICT_ORDER = {
    "true_positive": 3,
    "needs_investigation": 2,
    "benign_admin_activity": 1,
}


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    host: str
    first_seen: datetime
    last_seen: datetime
    summary: str
    mitre_technique: str
    confidence: str
    evidence: dict[str, Any]
    event_lines: list[int]


@dataclass
class HostAssessment:
    host: str
    alerts: list[Alert] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    score: int = 0
    verdict: str = "benign_admin_activity"
    escalation: str = "Close as expected administrative activity"
    key_observations: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_events(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            raw = line.strip()
            if not raw:
                continue
            event = json.loads(raw)
            event["_line"] = line_number
            event["_timestamp"] = datetime.fromisoformat(event["timestamp"])
            events.append(event)
    events.sort(key=lambda item: item["_timestamp"])
    return events


def match_filters(event: dict[str, Any], filters: dict[str, Any] | None) -> bool:
    if not filters:
        return True
    for field, expected in filters.items():
        value = event.get(field)
        if isinstance(expected, list):
            if value not in expected:
                return False
        else:
            if value != expected:
                return False
    return True


def detect_threshold_rule(rule: dict[str, Any], events: list[dict[str, Any]]) -> list[Alert]:
    matching = [
        event
        for event in events
        if event.get("event_id") == rule["event_id"] and match_filters(event, rule.get("filters"))
    ]
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for event in matching:
        key = tuple(event.get(field, "") for field in rule["group_by"])
        grouped[key].append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=rule["time_window_minutes"])

    for key, group_events in grouped.items():
        left = 0
        for right, current in enumerate(group_events):
            while group_events[left]["_timestamp"] < current["_timestamp"] - window:
                left += 1
            bucket = group_events[left : right + 1]
            if len(bucket) < rule["threshold"]:
                continue

            host = bucket[-1].get("host", "unknown")
            summary = rule["summary_template"].format(
                count=len(bucket),
                host=host,
                user=bucket[-1].get("user", "unknown"),
                source_ip=bucket[-1].get("source_ip", "unknown"),
                window=rule["time_window_minutes"],
            )
            alerts.append(
                Alert(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    severity=rule["severity"],
                    host=host,
                    first_seen=bucket[0]["_timestamp"],
                    last_seen=bucket[-1]["_timestamp"],
                    summary=summary,
                    mitre_technique=rule["mitre_technique"],
                    confidence=rule["confidence"],
                    evidence={
                        "group_by": dict(zip(rule["group_by"], key)),
                        "threshold": rule["threshold"],
                        "observed_count": len(bucket),
                    },
                    event_lines=[item["_line"] for item in bucket],
                )
            )
            break

    return alerts


def detect_keyword_rule(rule: dict[str, Any], events: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    field_name = rule["field"]
    keywords = [item.lower() for item in rule["keywords"]]

    for event in events:
        if event.get("event_id") != rule["event_id"]:
            continue
        if not match_filters(event, rule.get("filters")):
            continue

        value = str(event.get(field_name, ""))
        value_lower = value.lower()
        matched = [keyword for keyword in keywords if keyword in value_lower]
        if not matched:
            continue

        summary = rule["summary_template"].format(
            host=event.get("host", "unknown"),
            user=event.get("user", "unknown"),
            value=value,
        )
        alerts.append(
            Alert(
                rule_id=rule["id"],
                rule_name=rule["name"],
                severity=rule["severity"],
                host=event.get("host", "unknown"),
                first_seen=event["_timestamp"],
                last_seen=event["_timestamp"],
                summary=summary,
                mitre_technique=rule["mitre_technique"],
                confidence=rule["confidence"],
                evidence={
                    "field": field_name,
                    "matched_keywords": matched,
                    "value": value,
                },
                event_lines=[event["_line"]],
            )
        )

    return alerts


def run_detections(config: dict[str, Any], events: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule in config["rules"]:
        if rule["type"] == "threshold":
            alerts.extend(detect_threshold_rule(rule, events))
        elif rule["type"] == "keyword_match":
            alerts.extend(detect_keyword_rule(rule, events))
    alerts.sort(
        key=lambda item: (
            item.first_seen,
            -SEVERITY_SCORE[item.severity],
            item.rule_id,
        )
    )
    return alerts


def build_host_timeline(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    timeline: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        host = event.get("host", "unknown")
        timeline[host].append(
            {
                "time": event["_timestamp"],
                "line": event["_line"],
                "channel": event.get("channel", "unknown"),
                "event_id": event.get("event_id", "unknown"),
                "summary": event.get("message", "No message"),
            }
        )
    return timeline


def correlate_chain(config: dict[str, Any], alerts: list[Alert]) -> dict[str, dict[str, Any]]:
    correlation = config["correlation"]
    required = set(correlation["required_rule_ids"])
    window = timedelta(minutes=correlation["time_window_minutes"])
    result: dict[str, dict[str, Any]] = {}
    alerts_by_host: dict[str, list[Alert]] = defaultdict(list)

    for alert in alerts:
        alerts_by_host[alert.host].append(alert)

    for host, host_alerts in alerts_by_host.items():
        host_alerts.sort(key=lambda item: item.first_seen)
        for pivot in host_alerts:
            candidate_set = [
                item
                for item in host_alerts
                if pivot.first_seen <= item.first_seen <= pivot.first_seen + window
            ]
            if required.issubset({item.rule_id for item in candidate_set}):
                result[host] = {
                    "name": correlation["name"],
                    "severity": correlation["severity"],
                    "summary": correlation["description"],
                    "alerts": [item for item in candidate_set if item.rule_id in required],
                }
                break

    return result


def score_host(
    host: str,
    host_events: list[dict[str, Any]],
    host_alerts: list[Alert],
    correlation_hit: dict[str, Any] | None,
    tuning: dict[str, Any],
) -> HostAssessment:
    assessment = HostAssessment(host=host, alerts=host_alerts)
    assessment.timeline = [
        {
            "time": event["_timestamp"],
            "line": event["_line"],
            "summary": event.get("message", "No message"),
        }
        for event in host_events
    ]

    score = sum(SEVERITY_SCORE[alert.severity] for alert in host_alerts)
    observations: list[str] = []

    if correlation_hit:
        score += 25
        observations.append("Multiple related alerts formed a single attack chain on the same host.")

    external_success = any(
        event.get("event_id") == 4624 and event.get("source_ip_reputation") == "external"
        for event in host_events
    )
    if external_success:
        score += 20
        observations.append("Successful logon from an external source followed alert activity.")

    suspicious_network = any(event.get("tag") == "c2" for event in host_events)
    if suspicious_network:
        score += 15
        observations.append("PowerShell or related process connected to an external suspicious destination.")

    unknown_external_network = any(
        event.get("event_id") == 3 and event.get("destination_domain") and event.get("tag") == "unknown"
        for event in host_events
    )
    if unknown_external_network:
        score += 10
        observations.append("Host reached an uncommon external domain that still needs validation.")

    persistence_present = any(event.get("event_id") == 13 for event in host_events)
    if persistence_present:
        score += 10
        observations.append("Persistence was created via a registry Run key modification.")

    suspicious_parents = set(tuning["heuristics"]["suspicious_parents"])
    suspicious_parent_execution = any(
        event.get("event_id") == 1 and event.get("parent_image") in suspicious_parents
        for event in host_events
    )
    if suspicious_parent_execution:
        score += 15
        observations.append("An unusual parent process spawned PowerShell, which is often worth escalation review.")

    unsigned_scripting = any(
        event.get("event_id") == 1 and event.get("signed") is False
        for event in host_events
    )
    if unsigned_scripting:
        score += 10
        observations.append("Suspicious scripting was unsigned and lacked trusted publisher context.")

    allowlisted_users = set(tuning["allowlists"]["admin_users"])
    allowlisted_hosts = set(tuning["allowlists"]["admin_hosts"])
    expected_script_names = set(tuning["allowlists"]["expected_scripts"])

    admin_context = any(
        event.get("user") in allowlisted_users or event.get("host") in allowlisted_hosts
        for event in host_events
    )
    expected_script = any(event.get("script_name") in expected_script_names for event in host_events)
    all_signed = all(event.get("signed", True) for event in host_events if event.get("event_id") in {1, 13})

    if admin_context and expected_script and all_signed:
        score -= 45
        observations.append("Execution matched an allowlisted admin user, host, and signed maintenance script.")

    if not host_alerts:
        assessment.score = 0
        assessment.verdict = "benign_admin_activity"
        assessment.escalation = "No escalation required"
        assessment.key_observations = ["No alert-worthy activity identified."]
        assessment.recommended_actions = ["Keep monitoring and preserve the dataset for tuning."]
        return assessment

    score = max(score, 0)
    assessment.score = score

    if score >= 90:
        assessment.verdict = "true_positive"
        assessment.escalation = "Escalate to L2 / IR and isolate the host"
        assessment.recommended_actions = [
            "Isolate the endpoint from the network.",
            "Reset or disable affected user credentials.",
            "Collect process tree, autoruns, and volatile evidence.",
            "Escalate with timeline and evidence references.",
        ]
    elif score >= 40:
        assessment.verdict = "needs_investigation"
        assessment.escalation = "Escalate if the user cannot validate the activity"
        assessment.recommended_actions = [
            "Validate the user and business context for the execution.",
            "Review process lineage and any outbound connections.",
            "Check if the script path, hash, and signer are expected.",
            "Escalate if additional suspicious context appears.",
        ]
    else:
        assessment.verdict = "benign_admin_activity"
        assessment.escalation = "Close with tuning notes"
        assessment.recommended_actions = [
            "Document why the activity is expected.",
            "Tune the rule or add allowlist context.",
            "Retain the sample for future analyst training.",
        ]

    if not observations:
        observations.append("Alert score is driven only by single-event detections with limited context.")

    assessment.key_observations = observations
    return assessment


def assess_hosts(config: dict[str, Any], events: list[dict[str, Any]], alerts: list[Alert]) -> list[HostAssessment]:
    events_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    alerts_by_host: dict[str, list[Alert]] = defaultdict(list)

    for event in events:
        events_by_host[event.get("host", "unknown")].append(event)
    for alert in alerts:
        alerts_by_host[alert.host].append(alert)

    correlation_hits = correlate_chain(config, alerts)
    hosts = sorted(events_by_host)
    assessments = [
        score_host(
            host=host,
            host_events=events_by_host[host],
            host_alerts=alerts_by_host.get(host, []),
            correlation_hit=correlation_hits.get(host),
            tuning=config["tuning"],
        )
        for host in hosts
    ]
    assessments.sort(
        key=lambda item: (
            -VERDICT_ORDER[item.verdict],
            -item.score,
            item.host,
        )
    )
    return assessments


def format_alert(alert: Alert) -> str:
    return (
        f"- [{alert.severity.upper()}] {alert.rule_id} {alert.rule_name} | {alert.host} | "
        f"{alert.first_seen.isoformat()} | {alert.summary} | MITRE {alert.mitre_technique}"
    )


def render_report(events: list[dict[str, Any]], alerts: list[Alert], assessments: list[HostAssessment]) -> str:
    lines: list[str] = []
    lines.append("# SOC L1 Investigation Report")
    lines.append("")
    lines.append("## Dataset Overview")
    lines.append(f"- Total events: {len(events)}")
    lines.append(f"- Total alerts: {len(alerts)}")
    lines.append(f"- Hosts assessed: {len(assessments)}")
    lines.append("")
    lines.append("## Alerts")
    if alerts:
        for alert in alerts:
            lines.append(format_alert(alert))
    else:
        lines.append("- No alerts generated.")
    lines.append("")
    lines.append("## Host Assessments")
    for assessment in assessments:
        lines.append(
            f"### {assessment.host} | verdict={assessment.verdict} | score={assessment.score} | escalation={assessment.escalation}"
        )
        lines.append("")
        lines.append("Observations:")
        for item in assessment.key_observations:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("Triggered alerts:")
        if assessment.alerts:
            for alert in assessment.alerts:
                lines.append(
                    f"- {alert.rule_id} [{alert.severity}] confidence={alert.confidence} lines={alert.event_lines}"
                )
        else:
            lines.append("- None")
        lines.append("")
        lines.append("Timeline:")
        for item in assessment.timeline:
            lines.append(
                f"- {item['time'].isoformat()} line {item['line']}: {item['summary']}"
            )
        lines.append("")
        lines.append("Recommended actions:")
        for action in assessment.recommended_actions:
            lines.append(f"- {action}")
        lines.append("")
    lines.append("## Analyst Summary")
    tp_hosts = [item.host for item in assessments if item.verdict == "true_positive"]
    investigate_hosts = [item.host for item in assessments if item.verdict == "needs_investigation"]
    benign_hosts = [item.host for item in assessments if item.verdict == "benign_admin_activity"]
    lines.append(f"- True positive hosts: {', '.join(tp_hosts) if tp_hosts else 'none'}")
    lines.append(f"- Needs investigation: {', '.join(investigate_hosts) if investigate_hosts else 'none'}")
    lines.append(f"- Benign admin activity: {', '.join(benign_hosts) if benign_hosts else 'none'}")
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    base_dir = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Analyze Windows-style events for a SOC L1 portfolio project.")
    parser.add_argument("--events", type=Path, default=base_dir / "data" / "windows_events.jsonl")
    parser.add_argument("--rules", type=Path, default=base_dir / "rules" / "detection_rules.json")
    parser.add_argument("--output", type=Path, default=base_dir / "reports" / "sample_alert_report.md")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = load_json(args.rules)
    events = load_events(args.events)
    alerts = run_detections(config, events)
    assessments = assess_hosts(config, events, alerts)
    report = render_report(events, alerts, assessments)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report, encoding="utf-8")

    print("SOC L1 analysis complete")
    print(f"Events processed : {len(events)}")
    print(f"Alerts generated : {len(alerts)}")
    print(f"Hosts assessed   : {len(assessments)}")
    print(f"Report saved to  : {args.output}")


if __name__ == "__main__":
    main()
