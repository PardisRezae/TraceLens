from pathlib import Path
from typing import Any

from backend.models import DetectionRule


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = PROJECT_ROOT / "rules"


def _coerce_scalar(value: str) -> Any:
    value = value.strip()
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    try:
        return int(value)
    except ValueError:
        return value.strip("\"'")


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the small YAML subset used by this project rule format."""
    result: dict[str, Any] = {}
    active_section: str | None = None

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()

        if indent == 0:
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            if value:
                result[key] = _coerce_scalar(value)
                active_section = None
            else:
                result[key] = {}
                active_section = key
            continue

        if active_section is None:
            raise ValueError(f"Nested value without a section: {line}")

        key, _, value = line.partition(":")
        if not value:
            raise ValueError(f"Only simple key-value nesting is supported: {line}")
        result[active_section][key.strip()] = _coerce_scalar(value)

    return result


def load_rule(path: Path) -> DetectionRule:
    data = parse_simple_yaml(path.read_text(encoding="utf-8"))
    return DetectionRule(
        rule_id=str(data["id"]),
        name=str(data["name"]),
        description=str(data["description"]),
        severity=str(data["severity"]),
        source=str(data["source"]),
        match=dict(data.get("match", {})),
        contains=dict(data.get("contains", {})),
        threshold=dict(data["threshold"]) if data.get("threshold") else None,
        mitre_attack=dict(data.get("mitre_attack", {})),
    )


def load_rules(rules_dir: Path = RULES_DIR) -> list[DetectionRule]:
    return [load_rule(path) for path in sorted(rules_dir.glob("*.yml"))]

