from pathlib import Path

from backend.parser import load_events
from backend.rule_engine import run_detections
from backend.rules import load_rules


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def build_markdown_report() -> str:
    events = load_events()
    rules = load_rules()
    alerts = run_detections(events, rules)

    lines = [
        "# TraceLens Incident Summary",
        "",
        f"Parsed events: {len(events)}",
        f"Detection rules: {len(rules)}",
        f"Alerts generated: {len(alerts)}",
        "",
        "## Alerts",
        "",
    ]

    if not alerts:
        lines.append("No alerts generated.")
        return "\n".join(lines)

    for alert in alerts:
        technique_id = alert.mitre_attack.get("technique_id", "N/A")
        technique = alert.mitre_attack.get("technique", "Unknown technique")
        tactic = alert.mitre_attack.get("tactic", "Unknown tactic")

        lines.extend(
            [
                f"### {alert.severity.upper()} - {alert.name}",
                "",
                f"- Rule: `{alert.rule_id}`",
                f"- Source: `{alert.source}`",
                f"- First seen: `{alert.first_seen.isoformat()}`",
                f"- Last seen: `{alert.last_seen.isoformat()}`",
                f"- Matched events: `{alert.matched_event_count}`",
                f"- MITRE ATT&CK: `{technique_id}` {technique} ({tactic})",
                f"- Evidence: `{alert.evidence}`",
                "",
            ]
        )

    return "\n".join(lines)


def main() -> None:
    output_dir = PROJECT_ROOT / "generated-reports"
    output_dir.mkdir(exist_ok=True)
    output_path = output_dir / "incident-summary.md"
    output_path.write_text(build_markdown_report(), encoding="utf-8")
    print(f"Wrote {output_path}")


if __name__ == "__main__":
    main()
