#!/usr/bin/env python3
"""Generate a simple TrapWatch SOC dashboard from local Wazuh alerts."""

import html
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

MANAGER = "single-node-wazuh.manager-1"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
OUTPUT = Path.home() / "Downloads" / "TrapWatch" / "dashboard.html"


def read_alerts() -> list[dict]:
    result = subprocess.run(
        ["docker", "exec", MANAGER, "tail", "-n", "2000", ALERTS],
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
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = alert.get("rule") or {}
        groups = [str(g).lower() for g in rule.get("groups", [])]
        if "trapwatch" in groups:
            alerts.append(alert)
    return alerts


def rows(counter: Counter) -> str:
    if not counter:
        return "<tr><td colspan='2'>No data</td></tr>"
    return "".join(
        f"<tr><td>{html.escape(str(name))}</td><td>{count}</td></tr>"
        for name, count in counter.most_common(10)
    )


def main() -> int:
    try:
        alerts = read_alerts()
    except RuntimeError as error:
        print("ERROR:", error)
        print("Wazuh chalu aahe ka check kar: docker ps")
        return 1

    levels = Counter()
    usernames = Counter()
    commands = Counter()
    sources = Counter()
    events = Counter()
    high = 0
    for alert in alerts:
        rule = alert.get("rule") or {}
        data = alert.get("data") or {}
        level = int(rule.get("level", 0))
        levels[f"Level {level}"] += 1
        events[rule.get("description", "Unknown")] += 1
        if data.get("username"):
            usernames[data["username"]] += 1
        if data.get("input"):
            commands[data["input"]] += 1
        if data.get("src_ip"):
            sources[data["src_ip"]] += 1
        if level >= 8:
            high += 1

    recent = ""
    for alert in reversed(alerts[-10:]):
        rule = alert.get("rule") or {}
        data = alert.get("data") or {}
        recent += (
            "<tr>"
            f"<td>{html.escape(str(alert.get('timestamp', '-')))}</td>"
            f"<td>{html.escape(str(rule.get('description', '-')))}</td>"
            f"<td>{html.escape(str(rule.get('level', '-')))}</td>"
            f"<td>{html.escape(str(data.get('username', '-')))}</td>"
            f"<td>{html.escape(str(data.get('input', '-')))}</td>"
            "</tr>"
        )
    if not recent:
        recent = "<tr><td colspan='5'>No TrapWatch alerts yet</td></tr>"

    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TrapWatch SOC Dashboard</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:28px}}
h1{{margin:0 0 6px}} .muted{{color:#94a3b8}} .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;margin:24px 0}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:16px;padding:20px}} .num{{font-size:42px;font-weight:800;color:#38bdf8}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden;margin:12px 0 28px}}
th,td{{text-align:left;padding:12px;border-bottom:1px solid #334155}} th{{color:#7dd3fc}}
</style></head><body>
<h1>TrapWatch SOC Dashboard</h1>
<div class="muted">Live honeypot activity from Wazuh · Generated {generated}</div>
<div class="grid">
<div class="card"><div class="num">{len(alerts)}</div>Total TrapWatch alerts</div>
<div class="card"><div class="num">{high}</div>High-severity alerts (Level 8+)</div>
<div class="card"><div class="num">{len(sources)}</div>Source IPs</div>
<div class="card"><div class="num">{len(usernames)}</div>Targeted usernames</div>
</div>
<h2>Recent alerts</h2>
<table><tr><th>Time</th><th>Event</th><th>Level</th><th>Username</th><th>Command</th></tr>{recent}</table>
<h2>Alert types</h2><table><tr><th>Event</th><th>Count</th></tr>{rows(events)}</table>
<h2>Severity</h2><table><tr><th>Level</th><th>Count</th></tr>{rows(levels)}</table>
<h2>Targeted usernames</h2><table><tr><th>Username</th><th>Count</th></tr>{rows(usernames)}</table>
<h2>Commands used</h2><table><tr><th>Command</th><th>Count</th></tr>{rows(commands)}</table>
<h2>Source IPs</h2><table><tr><th>IP</th><th>Count</th></tr>{rows(sources)}</table>
</body></html>"""
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(page, encoding="utf-8")
    print("OK: TrapWatch dashboard tayar jhala.")
    print("File:", OUTPUT)
    print("Browser madhe ughadayla: open", OUTPUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
