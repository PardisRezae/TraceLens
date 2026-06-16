from collections import defaultdict
from datetime import timedelta
from typing import Any

from backend.models import Alert, DetectionRule, Event


SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _string_contains(haystack: Any, needle: str) -> bool:
    return needle.lower() in str(haystack).lower()


def event_matches_rule(event: Event, rule: DetectionRule) -> bool:
    if event.source != rule.source:
        return False

    for field, expected in rule.match.items():
        if str(event.get(field, "")) != str(expected):
            return False

    for field, expected_substring in rule.contains.items():
        if not _string_contains(event.get(field, ""), expected_substring):
            return False

    return True


def _single_event_alert(rule: DetectionRule, event: Event) -> Alert:
    return Alert(
        rule_id=rule.rule_id,
        name=rule.name,
        description=rule.description,
        severity=rule.severity,
        source=rule.source,
        first_seen=event.timestamp,
        last_seen=event.timestamp,
        matched_event_count=1,
        evidence={
            "event_type": event.event_type,
            "src_ip": event.get("src_ip", "unknown"),
            "user": event.get("user", "unknown"),
            "raw": event.raw,
        },
        mitre_attack=rule.mitre_attack,
    )


def _threshold_alerts(rule: DetectionRule, events: list[Event]) -> list[Alert]:
    if not rule.threshold:
        return []

    group_by = str(rule.threshold["group_by"])
    required_count = int(rule.threshold["count"])
    window = timedelta(minutes=int(rule.threshold["window_minutes"]))
    grouped: dict[str, list[Event]] = defaultdict(list)

    for event in events:
        grouped[str(event.get(group_by, "unknown"))].append(event)

    alerts: list[Alert] = []
    seen_groups: set[str] = set()

    for group_value, group_events in grouped.items():
        group_events.sort(key=lambda event: event.timestamp)
        for start_index, first_event in enumerate(group_events):
            window_events = [
                event
                for event in group_events[start_index:]
                if event.timestamp - first_event.timestamp <= window
            ]
            if len(window_events) < required_count or group_value in seen_groups:
                continue

            seen_groups.add(group_value)
            last_event = window_events[-1]
            alerts.append(
                Alert(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    description=rule.description,
                    severity=rule.severity,
                    source=rule.source,
                    first_seen=first_event.timestamp,
                    last_seen=last_event.timestamp,
                    matched_event_count=len(window_events),
                    evidence={
                        "group_by": group_by,
                        "group_value": group_value,
                        "window_minutes": int(rule.threshold["window_minutes"]),
                        "sample_raw": first_event.raw,
                    },
                    mitre_attack=rule.mitre_attack,
                )
            )
            break

    return alerts


def run_detections(events: list[Event], rules: list[DetectionRule]) -> list[Alert]:
    alerts: list[Alert] = []

    for rule in rules:
        matching_events = [event for event in events if event_matches_rule(event, rule)]
        if rule.threshold:
            alerts.extend(_threshold_alerts(rule, matching_events))
        else:
            alerts.extend(_single_event_alert(rule, event) for event in matching_events)

    return sorted(
        alerts,
        key=lambda alert: (SEVERITY_RANK.get(alert.severity, 0), alert.last_seen),
        reverse=True,
    )

