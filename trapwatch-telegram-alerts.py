#!/usr/bin/env python3
"""Send new high-severity TrapWatch Wazuh alerts to Telegram.

Run on Mike's Mac while Wazuh and Cowrie containers are running.
Reads the private config created by trapwatch-telegram-test-v2.py.
Existing alerts are marked as seen at startup; only new alerts are sent.
Stop with Ctrl+C.
"""

import hashlib
import json
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

CONFIG = Path.home() / "Downloads" / "TrapWatch" / "telegram-config.json"
MANAGER = "single-node-wazuh.manager-1"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
MIN_LEVEL = 8


def send_telegram(token: str, chat_id: int, text: str) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text})
    config = f'url = "{url}"\nsilent\nshow-error\nfail-with-body\ndata = "{data}"\n'
    result = subprocess.run(
        ["curl", "--config", "-"],
        input=config,
        text=True,
        capture_output=True,
        timeout=25,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stdout or result.stderr).strip())


def read_alerts() -> list[dict]:
    result = subprocess.run(
        ["docker", "exec", MANAGER, "tail", "-n", "300", ALERTS],
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Wazuh alerts vachta aale nahi.")
    alerts = []
    for line in result.stdout.splitlines():
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return alerts


def is_trapwatch(alert: dict) -> bool:
    rule = alert.get("rule") or {}
    groups = [str(g).lower() for g in rule.get("groups", [])]
    return "trapwatch" in groups and int(rule.get("level", 0)) >= MIN_LEVEL


def alert_key(alert: dict) -> str:
    raw = json.dumps(alert, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def format_alert(alert: dict) -> str:
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    mitre = rule.get("mitre") or {}
    lines = [
        "🚨 TrapWatch Alert",
        str(rule.get("description", "Honeypot activity")),
        f"Level: {rule.get('level', '-')}",
    ]
    if data.get("username"):
        lines.append(f"Username: {data['username']}")
    if data.get("src_ip"):
        lines.append(f"Source IP: {data['src_ip']}")
    if data.get("input"):
        lines.append(f"Command: {data['input']}")
    if mitre.get("id"):
        ids = mitre["id"] if isinstance(mitre["id"], list) else [mitre["id"]]
        lines.append("MITRE: " + ", ".join(map(str, ids)))
    return "\n".join(lines)


def main() -> int:
    if not CONFIG.exists():
        print("ERROR: telegram-config.json sapadla nahi.")
        print("Aadhi trapwatch-telegram-test-v2.py run kar.")
        return 1
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    token = config["bot_token"]
    chat_id = config["chat_id"]

    try:
        seen = {alert_key(a) for a in read_alerts() if is_trapwatch(a)}
    except RuntimeError as error:
        print(f"ERROR: {error}")
        print("Wazuh chalu aahe ka check kar: docker ps")
        return 1

    print("TrapWatch Telegram alerts chalu aahet.")
    print("Aata dusrya Terminal madhe test login kar.")
    print("Band karayla Ctrl+C dab.")
    while True:
        try:
            for alert in read_alerts():
                if not is_trapwatch(alert):
                    continue
                key = alert_key(alert)
                if key in seen:
                    continue
                seen.add(key)
                send_telegram(token, chat_id, format_alert(alert))
                print("Telegram alert pathavla:", (alert.get("rule") or {}).get("description"))
        except KeyboardInterrupt:
            print("\nBand kela.")
            return 0
        except Exception as error:
            print("Warning:", error)
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
