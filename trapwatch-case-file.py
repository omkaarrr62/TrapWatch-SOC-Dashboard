#!/usr/bin/env python3
"""Create a TrapWatch investigation case file from local Wazuh alerts.

The case file groups recent TrapWatch alerts into a simple timeline and adds
a SHA-256 hash of the evidence text. The hash helps show whether the saved
evidence was changed later. It runs only on Mike's Mac and reads the local
Wazuh manager container.
"""

import hashlib
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

MANAGER = "single-node-wazuh.manager-1"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
OUTPUT = Path.home() / "Downloads" / "TrapWatch" / "investigation-case-file.md"


def read_alerts() -> list[dict]:
    result = subprocess.run(
        ["docker", "exec", MANAGER, "tail", "-n", "3000", ALERTS],
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Wazuh alerts vachta aale nahi.")

    alerts = []
    for line in result.stdout.splitlines():
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = alert.get("rule") or {}
        groups = [str(group).lower() for group in rule.get("groups", [])]
        if "trapwatch" in groups:
            alerts.append(alert)
    return alerts[-50:]


def value(alert: dict, *names: str) -> str:
    data = alert.get("data") or {}
    for name in names:
        found = data.get(name) or alert.get(name)
        if found not in (None, ""):
            return str(found)
    return "-"


def mitre_ids(alert: dict) -> str:
    rule = alert.get("rule") or {}
    mitre = rule.get("mitre") or {}
    ids = mitre.get("id", [])
    if not isinstance(ids, list):
        ids = [ids]
    return ", ".join(map(str, ids)) or "-"


def main() -> int:
    try:
        alerts = read_alerts()
    except RuntimeError as error:
        print("ERROR:", error)
        print("Wazuh chalu aahe ka check kar: docker ps")
        return 1

    if not alerts:
        print("ERROR: TrapWatch alerts sapadle nahit.")
        return 1

    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    case_id = "TW-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    levels = [int((alert.get("rule") or {}).get("level", 0)) for alert in alerts]
    highest = max(levels) if levels else 0
    usernames = Counter(value(alert, "username", "srcuser", "user") for alert in alerts)
    source_ips = Counter(value(alert, "src_ip", "srcip", "source_ip") for alert in alerts)
    commands = [value(alert, "input", "command") for alert in alerts]
    commands = [command for command in commands if command != "-"]

    timeline_lines = []
    evidence_lines = []
    for alert in alerts:
        rule = alert.get("rule") or {}
        timestamp = alert.get("timestamp", "-")
        description = rule.get("description", "Honeypot activity")
        level = rule.get("level", "-")
        username = value(alert, "username", "srcuser", "user")
        src_ip = value(alert, "src_ip", "srcip", "source_ip")
        command = value(alert, "input", "command")
        timeline_lines.append(
            f"| {timestamp} | {level} | {description} | {username} | {src_ip} | {command} | {mitre_ids(alert)} |"
        )
        evidence_lines.append(json.dumps(alert, sort_keys=True, ensure_ascii=False))

    evidence_text = "\n".join(evidence_lines)
    evidence_hash = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()

    top_users = ", ".join(f"{name} ({count})" for name, count in usernames.most_common(5))
    top_ips = ", ".join(f"{name} ({count})" for name, count in source_ips.most_common(5))
    command_text = ", ".join(dict.fromkeys(commands)) or "No command recorded"

    report = f"""# TrapWatch Investigation Case File

Case ID: {case_id}
Generated: {generated}
Environment: Local isolated honeypot lab

## Case summary
TrapWatch recorded {len(alerts)} recent honeypot alerts. The highest severity was level {highest}. This activity happened on an isolated honeypot, so no real production system was compromised.

## Key findings
- Highest severity: Level {highest}
- Most targeted usernames: {top_users}
- Source IPs: {top_ips}
- Commands observed: {command_text}

## Timeline
| Time | Level | Event | Username | Source IP | Command | MITRE ATT&CK |
|---|---:|---|---|---|---|---|
{chr(10).join(timeline_lines)}

## Analyst conclusion
The honeypot captured attacker-style login and command activity. In a production network, the analyst should check whether the same source IP targeted other systems, search for successful logins, preserve logs, and block or monitor the source according to company policy.

## Recommended action
1. Preserve the original logs and this case file.
2. Check whether the same source IP appears on other systems.
3. Review successful logins and executed commands.
4. Block or monitor the source IP if company policy allows.
5. Close the case only after confirming no real system was affected.

## Evidence integrity
SHA-256 hash of the alert evidence used in this case file:

`{evidence_hash}`

If the evidence text changes, this hash will change. This helps show whether the saved evidence was modified later.
"""

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(report, encoding="utf-8")
    print("OK: Investigation case file tayar jhala.")
    print("Case ID:", case_id)
    print("File:", OUTPUT)
    print("Evidence SHA-256:", evidence_hash)
    return 0


if __name__ == "__main__":
    sys.exit(main())
