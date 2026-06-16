from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source: str
    event_type: str
    raw: str
    fields: dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        if key == "source":
            return self.source
        if key == "event_type":
            return self.event_type
        if key == "timestamp":
            return self.timestamp
        return self.fields.get(key, default)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "source": self.source,
            "event_type": self.event_type,
            "raw": self.raw,
            **self.fields,
        }


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    name: str
    description: str
    severity: str
    source: str
    match: dict[str, Any]
    contains: dict[str, str]
    mitre_attack: dict[str, str]
    threshold: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "source": self.source,
            "match": self.match,
            "contains": self.contains,
            "threshold": self.threshold,
            "mitre_attack": self.mitre_attack,
        }


@dataclass(frozen=True)
class Alert:
    rule_id: str
    name: str
    description: str
    severity: str
    source: str
    first_seen: datetime
    last_seen: datetime
    matched_event_count: int
    evidence: dict[str, Any]
    mitre_attack: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "source": self.source,
            "first_seen": self.first_seen.isoformat().replace("+00:00", "Z"),
            "last_seen": self.last_seen.isoformat().replace("+00:00", "Z"),
            "matched_event_count": self.matched_event_count,
            "evidence": self.evidence,
            "mitre_attack": self.mitre_attack,
        }

