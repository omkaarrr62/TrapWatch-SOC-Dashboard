#!/usr/bin/env python3
"""Create an English + Marathi incident summary from the latest TrapWatch alert.

This first version is rule-based and runs fully on Mike's Mac. It reads the
latest high-severity TrapWatch alert from the local Wazuh manager and writes
a Markdown report in ~/Downloads/TrapWatch/.
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

MANAGER = "single-node-wazuh.manager-1"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
OUTPUT = Path.home() / "Downloads" / "TrapWatch" / "incident-summary.md"


def latest_alert() -> dict | None:
    result = subprocess.run(
        ["docker", "exec", MANAGER, "tail", "-n", "500", ALERTS],
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Wazuh alerts vachta aale nahi.")
    found = None
    for line in result.stdout.splitlines():
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = alert.get("rule") or {}
        groups = [str(g).lower() for g in rule.get("groups", [])]
        if "trapwatch" in groups and int(rule.get("level", 0)) >= 8:
            found = alert
    return found


def main() -> int:
    try:
        alert = latest_alert()
    except RuntimeError as error:
        print("ERROR:", error)
        print("Wazuh chalu aahe ka check kar: docker ps")
        return 1
    if not alert:
        print("ERROR: TrapWatch cha motha alert sapadla nahi.")
        return 1

    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    mitre = rule.get("mitre") or {}
    mitre_ids = mitre.get("id", [])
    if not isinstance(mitre_ids, list):
        mitre_ids = [mitre_ids]
    description = rule.get("description", "Honeypot activity")
    level = rule.get("level", "-")
    username = data.get("username", "-")
    src_ip = data.get("src_ip", "-")
    command = data.get("input", "-")
    timestamp = alert.get("timestamp", "-")
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    report = f"""# TrapWatch Incident Summary

Generated: {generated}

## Alert
- Time: {timestamp}
- Event: {description}
- Severity level: {level}
- Username: {username}
- Source IP: {src_ip}
- Command: {command}
- MITRE ATT&CK: {', '.join(map(str, mitre_ids)) or '-'}

## English summary
TrapWatch detected high-severity activity on the honeypot: {description}. The activity used the username `{username}` from source IP `{src_ip}` and was assigned severity level {level}. Because this happened on an isolated honeypot, no real system was compromised. The recommended action is to review the full session, check whether the same source IP appears repeatedly, and block or monitor that source if this were a production network.

## Marathi summary
TrapWatch ne saplyavar mothi sanshayaspad activity shodhli: {description}. Hi activity `{username}` username aani `{src_ip}` source IP varun jhali, aani ticha severity level {level} aahe. He veglya saplyavar jhala aslyamule kharya system la dhoka jhala nahi. Pudhe sampurna session baghaycha, toch source IP parat yetoy ka te check karaycha, aani kharya network madhe asel tar tya source la block kinva monitor karaycha.
"""
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(report, encoding="utf-8")
    print("OK: Incident summary tayar jhala.")
    print("File:", OUTPUT)
    print()
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
