#!/usr/bin/env python3
"""Generate a professional TrapWatch SOC dashboard from local Wazuh alerts.

Runs only on Mike's Mac. It reads TrapWatch alerts from the local Wazuh
manager container and writes a self-contained HTML dashboard with no
external libraries or internet dependency.
"""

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
        ["docker", "exec", MANAGER, "tail", "-n", "5000", ALERTS],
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
    return alerts


def esc(value: object) -> str:
    return html.escape(str(value if value not in (None, "") else "-"))


def data_value(alert: dict, *names: str) -> str:
    data = alert.get("data") or {}
    for name in names:
        value = data.get(name) or alert.get(name)
        if value not in (None, ""):
            return str(value)
    return "-"


def mitre_ids(alert: dict) -> list[str]:
    rule = alert.get("rule") or {}
    mitre = rule.get("mitre") or {}
    ids = mitre.get("id", [])
    if not isinstance(ids, list):
        ids = [ids]
    return [str(item) for item in ids if item]


def bar_rows(counter: Counter, limit: int = 6) -> str:
    if not counter:
        return '<div class="empty">No data yet</div>'
    maximum = max(counter.values()) or 1
    rows = []
    for name, count in counter.most_common(limit):
        width = max(6, round(count / maximum * 100))
        rows.append(
            '<div class="bar-row">'
            f'<div class="bar-label" title="{esc(name)}">{esc(name)}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{width}%"></div></div>'
            f'<div class="bar-count">{count}</div>'
            "</div>"
        )
    return "".join(rows)


def severity_badge(level: int) -> str:
    if level >= 12:
        label, css = "Critical", "critical"
    elif level >= 10:
        label, css = "High", "high"
    elif level >= 8:
        label, css = "Medium", "medium"
    else:
        label, css = "Low", "low"
    return f'<span class="badge {css}">L{level} · {label}</span>'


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
    mitre = Counter()
    successful_logins = 0
    failed_logins = 0
    brute_force = 0
    high = 0
    critical = 0

    for alert in alerts:
        rule = alert.get("rule") or {}
        level = int(rule.get("level", 0))
        description = str(rule.get("description", "Unknown event"))
        levels[level] += 1
        events[description] += 1
        if level >= 8:
            high += 1
        if level >= 12:
            critical += 1
        if "successful login" in description.lower():
            successful_logins += 1
        if "failed login" in description.lower():
            failed_logins += 1
        if "brute" in description.lower():
            brute_force += 1

        username = data_value(alert, "username", "srcuser", "user")
        command = data_value(alert, "input", "command")
        source = data_value(alert, "src_ip", "srcip", "source_ip")
        if username != "-":
            usernames[username] += 1
        if command != "-":
            commands[command] += 1
        if source != "-":
            sources[source] += 1
        for item in mitre_ids(alert):
            mitre[item] += 1

    recent_rows = []
    for alert in reversed(alerts[-15:]):
        rule = alert.get("rule") or {}
        level = int(rule.get("level", 0))
        recent_rows.append(
            "<tr>"
            f"<td class='time'>{esc(alert.get('timestamp', '-'))}</td>"
            f"<td>{severity_badge(level)}</td>"
            f"<td>{esc(rule.get('description', '-'))}</td>"
            f"<td>{esc(data_value(alert, 'username', 'srcuser', 'user'))}</td>"
            f"<td class='mono'>{esc(data_value(alert, 'src_ip', 'srcip', 'source_ip'))}</td>"
            f"<td class='mono'>{esc(data_value(alert, 'input', 'command'))}</td>"
            f"<td>{esc(', '.join(mitre_ids(alert)) or '-')}</td>"
            "</tr>"
        )
    if not recent_rows:
        recent_rows.append("<tr><td colspan='7' class='empty'>No TrapWatch alerts yet</td></tr>")

    severity_counter = Counter({f"Level {level}": count for level, count in sorted(levels.items())})
    generated = datetime.now().astimezone().strftime("%d %b %Y, %I:%M %p %Z")
    latest_time = alerts[-1].get("timestamp", "-") if alerts else "-"
    risk_label = "CRITICAL" if critical else "HIGH" if high else "MONITORING"
    risk_class = "critical" if critical else "high" if high else "low"

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TrapWatch SOC Dashboard</title>
<style>
  :root {{
    --bg:#07111f; --panel:#0d1b2e; --panel2:#10233c; --line:#1e3a5f;
    --text:#e8f1ff; --muted:#8fa8c8; --blue:#38bdf8; --cyan:#22d3ee;
    --green:#34d399; --amber:#fbbf24; --orange:#fb923c; --red:#f87171;
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; color:var(--text); background:
      radial-gradient(circle at top right, rgba(56,189,248,.16), transparent 34rem),
      radial-gradient(circle at top left, rgba(34,211,238,.10), transparent 28rem),
      var(--bg);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }}
  .wrap {{ max-width:1440px; margin:0 auto; padding:28px; }}
  header {{
    display:flex; justify-content:space-between; gap:24px; align-items:flex-start;
    padding:26px 28px; border:1px solid var(--line); border-radius:22px;
    background:linear-gradient(135deg, rgba(16,35,60,.96), rgba(13,27,46,.88));
    box-shadow:0 24px 70px rgba(0,0,0,.28);
  }}
  .eyebrow {{ color:var(--cyan); font-size:12px; font-weight:800; letter-spacing:.18em; text-transform:uppercase; }}
  h1 {{ margin:7px 0 8px; font-size:clamp(34px,5vw,58px); line-height:1; letter-spacing:-.04em; }}
  .subtitle {{ color:var(--muted); font-size:16px; }}
  .status {{ min-width:220px; text-align:right; }}
  .live {{ display:inline-flex; align-items:center; gap:9px; padding:9px 13px; border:1px solid rgba(52,211,153,.35); border-radius:999px; color:#a7f3d0; background:rgba(52,211,153,.09); font-weight:800; }}
  .dot {{ width:10px; height:10px; border-radius:50%; background:var(--green); box-shadow:0 0 18px var(--green); }}
  .generated {{ margin-top:13px; color:var(--muted); font-size:13px; line-height:1.6; }}
  .risk {{ display:inline-block; margin-top:10px; padding:7px 11px; border-radius:999px; font-size:12px; font-weight:900; letter-spacing:.12em; }}
  .kpis {{ display:grid; grid-template-columns:repeat(6,1fr); gap:16px; margin:20px 0; }}
  .kpi, .panel {{
    border:1px solid var(--line); border-radius:18px; background:linear-gradient(180deg,var(--panel2),var(--panel));
    box-shadow:0 18px 45px rgba(0,0,0,.20);
  }}
  .kpi {{ padding:20px; min-height:132px; }}
  .kpi-label {{ color:var(--muted); font-size:12px; font-weight:800; letter-spacing:.11em; text-transform:uppercase; }}
  .kpi-num {{ margin:12px 0 5px; font-size:42px; font-weight:900; letter-spacing:-.04em; }}
  .kpi-note {{ color:var(--muted); font-size:13px; }}
  .blue {{ color:var(--blue); }} .red {{ color:var(--red); }} .amber {{ color:var(--amber); }}
  .orange {{ color:var(--orange); }} .green {{ color:var(--green); }} .cyan {{ color:var(--cyan); }}
  .grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:16px; margin:16px 0; }}
  .panel {{ padding:22px; }}
  .panel h2 {{ margin:0 0 5px; font-size:19px; letter-spacing:-.02em; }}
  .panel p {{ margin:0 0 18px; color:var(--muted); font-size:13px; }}
  .bar-row {{ display:grid; grid-template-columns:minmax(92px,1.1fr) 2fr 34px; gap:12px; align-items:center; margin:13px 0; }}
  .bar-label {{ overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#cbd5e1; font-size:14px; }}
  .bar-track {{ height:10px; overflow:hidden; border-radius:999px; background:#162c49; }}
  .bar-fill {{ height:100%; border-radius:999px; background:linear-gradient(90deg,var(--blue),var(--cyan)); }}
  .bar-count {{ text-align:right; font-weight:800; }}
  .table-panel {{ padding:0; overflow:hidden; }}
  .table-head {{ padding:22px 22px 4px; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; min-width:980px; border-collapse:collapse; }}
  th {{ padding:14px 16px; text-align:left; color:#7dd3fc; background:rgba(56,189,248,.06); font-size:12px; letter-spacing:.09em; text-transform:uppercase; }}
  td {{ padding:15px 16px; border-top:1px solid rgba(30,58,95,.72); color:#dbeafe; font-size:14px; vertical-align:top; }}
  tr:hover td {{ background:rgba(56,189,248,.045); }}
  .time {{ color:var(--muted); white-space:nowrap; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }}
  .badge {{ display:inline-block; padding:5px 9px; border-radius:999px; font-size:12px; font-weight:900; white-space:nowrap; }}
  .badge.critical, .risk.critical {{ color:#fecaca; background:rgba(248,113,113,.16); border:1px solid rgba(248,113,113,.38); }}
  .badge.high, .risk.high {{ color:#fed7aa; background:rgba(251,146,60,.15); border:1px solid rgba(251,146,60,.38); }}
  .badge.medium {{ color:#fde68a; background:rgba(251,191,36,.14); border:1px solid rgba(251,191,36,.34); }}
  .badge.low, .risk.low {{ color:#a7f3d0; background:rgba(52,211,153,.13); border:1px solid rgba(52,211,153,.34); }}
  .empty {{ color:var(--muted); padding:18px 0; }}
  footer {{ display:flex; justify-content:space-between; gap:20px; padding:22px 4px 4px; color:var(--muted); font-size:13px; }}
  @media (max-width:1100px) {{ .kpis {{ grid-template-columns:repeat(3,1fr); }} .grid {{ grid-template-columns:1fr 1fr; }} }}
  @media (max-width:720px) {{
    .wrap {{ padding:16px; }} header {{ flex-direction:column; }} .status {{ text-align:left; }}
    .kpis {{ grid-template-columns:1fr 1fr; }} .grid {{ grid-template-columns:1fr; }} footer {{ flex-direction:column; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="eyebrow">Honeypot · Wazuh SIEM · Telegram Alerts</div>
      <h1>TrapWatch SOC Dashboard</h1>
      <div class="subtitle">Live attacker activity captured by an isolated Cowrie honeypot and analyzed through Wazuh.</div>
    </div>
    <div class="status">
      <div class="live"><span class="dot"></span> SYSTEM MONITORING</div>
      <div class="generated">Generated {esc(generated)}<br>Latest alert: {esc(latest_time)}</div>
      <div class="risk {risk_class}">RISK: {risk_label}</div>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-label">Total Alerts</div><div class="kpi-num blue">{len(alerts)}</div><div class="kpi-note">TrapWatch events in Wazuh</div></div>
    <div class="kpi"><div class="kpi-label">High Severity</div><div class="kpi-num orange">{high}</div><div class="kpi-note">Level 8 and above</div></div>
    <div class="kpi"><div class="kpi-label">Critical</div><div class="kpi-num red">{critical}</div><div class="kpi-note">Level 12 and above</div></div>
    <div class="kpi"><div class="kpi-label">Successful Logins</div><div class="kpi-num amber">{successful_logins}</div><div class="kpi-note">Honeypot account access</div></div>
    <div class="kpi"><div class="kpi-label">Failed Logins</div><div class="kpi-num cyan">{failed_logins}</div><div class="kpi-note">Password guessing attempts</div></div>
    <div class="kpi"><div class="kpi-label">Brute Force</div><div class="kpi-num red">{brute_force}</div><div class="kpi-note">Correlation rule triggered</div></div>
  </section>

  <section class="grid">
    <div class="panel"><h2>Severity Distribution</h2><p>Alert levels generated by Wazuh rules.</p>{bar_rows(severity_counter)}</div>
    <div class="panel"><h2>Targeted Usernames</h2><p>Accounts attackers tried most often.</p>{bar_rows(usernames)}</div>
    <div class="panel"><h2>Source IPs</h2><p>Where honeypot activity came from.</p>{bar_rows(sources)}</div>
    <div class="panel"><h2>Alert Types</h2><p>Most common TrapWatch detections.</p>{bar_rows(events)}</div>
    <div class="panel"><h2>Commands Observed</h2><p>Commands entered inside the honeypot.</p>{bar_rows(commands)}</div>
    <div class="panel"><h2>MITRE ATT&amp;CK</h2><p>Techniques mapped by detection rules.</p>{bar_rows(mitre)}</div>
  </section>

  <section class="panel table-panel">
    <div class="table-head">
      <h2>Recent Security Alerts</h2>
      <p>Latest honeypot activity, newest first.</p>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Username</th><th>Source IP</th><th>Command</th><th>MITRE</th></tr></thead>
        <tbody>{''.join(recent_rows)}</tbody>
      </table>
    </div>
  </section>

  <footer>
    <div>TrapWatch · Local isolated lab environment · No production system exposed</div>
    <div>Built by Omkar Sahane · MCA Cyber Security</div>
  </footer>
</div>
</body>
</html>"""

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(page, encoding="utf-8")
    print("OK: Professional TrapWatch dashboard tayar jhala.")
    print("File:", OUTPUT)
    print("Browser madhe ughadayla: open", OUTPUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
