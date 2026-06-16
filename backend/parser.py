import json
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from backend.models import Event


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DATA_DIR = PROJECT_ROOT / "sample-data"


def parse_timestamp(value: str) -> datetime:
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_key_value_log(line: str, source: str) -> Event:
    parts = shlex.split(line)
    if not parts:
        raise ValueError("Cannot parse an empty log line.")

    timestamp = parse_timestamp(parts[0])
    fields: dict[str, str] = {}
    for part in parts[1:]:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        fields[key] = value

    event_type = fields.pop("event", fields.get("event_type", "unknown"))
    return Event(
        timestamp=timestamp,
        source=source,
        event_type=event_type,
        raw=line,
        fields=fields,
    )


def parse_cloudtrail_line(line: str) -> Event:
    record = json.loads(line)
    event_name = record.get("eventName", "unknown")
    user_identity = record.get("userIdentity", {})
    request_parameters = record.get("requestParameters", {})

    fields = {
        "event_name": event_name,
        "user": user_identity.get("userName", "unknown"),
        "user_type": user_identity.get("type", "unknown"),
        "src_ip": record.get("sourceIPAddress", "unknown"),
        "user_agent": record.get("userAgent", "unknown"),
        "aws_region": record.get("awsRegion", "unknown"),
        "policy_arn": request_parameters.get("policyArn", ""),
        "target_user": request_parameters.get("userName", ""),
    }

    return Event(
        timestamp=parse_timestamp(record["eventTime"]),
        source="cloudtrail",
        event_type=event_name,
        raw=line,
        fields=fields,
    )


def parse_log_file(path: Path) -> list[Event]:
    if path.name == "cloudtrail.jsonl":
        return [
            parse_cloudtrail_line(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    source = path.stem
    return [
        parse_key_value_log(line, source)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def load_events(data_dir: Path = SAMPLE_DATA_DIR) -> list[Event]:
    events: list[Event] = []
    for path in sorted(data_dir.iterdir()):
        if path.suffix not in {".log", ".jsonl"}:
            continue
        events.extend(parse_log_file(path))
    return sorted(events, key=lambda event: event.timestamp)


def event_dicts(events: Iterable[Event]) -> list[dict[str, object]]:
    return [event.to_dict() for event in events]

