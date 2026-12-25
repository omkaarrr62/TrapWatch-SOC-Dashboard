# TrapWatch — Live Honeypot + AI SOC Dashboard

TrapWatch is a cyber security project that uses a honeypot to capture attack attempts, analyzes the logs, and presents them in a SOC-style dashboard with alerts.

## Problem

Small organizations often do not know who is attacking their servers, what usernames attackers try, or which commands they run after login. TrapWatch records this activity safely in an isolated fake server so it can be analyzed without risking a real system.

## How it works

1. **Cowrie honeypot** runs as a fake SSH server inside Docker.
2. Attackers try to log in and run commands, believing it is a real server.
3. Every login attempt and command is recorded in logs.
4. Logs are analyzed for brute-force patterns and suspicious behavior.
5. A dashboard shows attack count, source IPs, targeted usernames, and severity.
6. High-severity activity triggers an alert.

## Tech stack

- Docker
- Cowrie SSH Honeypot
- Wazuh SIEM
- Professional custom SOC dashboard
- Investigation case file with SHA-256 evidence hash
- Telegram Alerts
- Python for log analysis

## Progress

- [x] Docker setup on Mac
- [x] Cowrie honeypot running locally
- [x] Test login as `root` into the fake server
- [x] Verified login and commands in Cowrie logs
- [x] Wazuh SIEM integration with custom TrapWatch alert rules
- [x] Verified connection, successful-login, and command alerts in the Wazuh dashboard
- [x] Professional custom SOC dashboard with risk level, severity distribution, MITRE ATT&CK mapping, targeted usernames, source IPs, and commands
- [x] Investigation case file with alert timeline, analyst conclusion, recommended action, and SHA-256 evidence hash
- [x] Telegram alerts for high-severity Wazuh events
- [ ] Cloud deployment on an isolated server
- [x] AI incident summary in English and Marathi
- [x] Brute-force detection: 5 failed logins in 2 minutes triggers a level 12 alert

## Verified result

A local test attack generated 5 Wazuh alerts: a new honeypot connection, a successful `root` login at level 10, and 3 command-execution alerts at level 8.

![TrapWatch alerts in the Wazuh dashboard](wazuh-trapwatch-alerts.png)

Custom Wazuh rules are available in [`local_rules.xml`](local_rules.xml), and the local integration setup is available in [`trapwatch-wazuh-setup.py`](trapwatch-wazuh-setup.py).

A later local test verified the full alert chain: a successful honeypot login generated a level 10 Wazuh alert, which was delivered to Telegram in real time. The alert sender is available in [`trapwatch-telegram-alerts.py`](trapwatch-telegram-alerts.py). Bot credentials are kept in a private local config file and are not stored in this repository.

TrapWatch can also generate an English and Marathi incident summary from the latest high-severity alert, including severity, username, source IP, command, MITRE ATT&CK mapping, and recommended action. See [`trapwatch-ai-summary.py`](trapwatch-ai-summary.py).

A professional custom SOC dashboard summarizes total, high-severity, and critical alerts, successful and failed logins, brute-force detections, risk level, severity distribution, source IPs, targeted usernames, commands, MITRE ATT&CK techniques, and recent activity from Wazuh. See [`trapwatch-dashboard-pro.py`](trapwatch-dashboard-pro.py). The earlier lightweight version is available in [`trapwatch-dashboard.py`](trapwatch-dashboard.py).

![TrapWatch professional SOC dashboard](trapwatch-professional-dashboard.png)

TrapWatch can also generate an investigation case file from recent alerts, including a timeline, key findings, analyst conclusion, recommended action, and a SHA-256 hash of the alert evidence to help detect later modification. See [`trapwatch-case-file.py`](trapwatch-case-file.py).

TrapWatch also detects possible brute-force activity: 5 failed honeypot logins from the same source IP within 2 minutes generate a level 12 Wazuh alert mapped to MITRE ATT&CK T1110. See [`trapwatch-bruteforce-setup.py`](trapwatch-bruteforce-setup.py) and [`trapwatch-bruteforce-test.sh`](trapwatch-bruteforce-test.sh).

## Run locally (test only)

```bash
docker compose up -d
docker ps
ssh -p 2222 root@127.0.0.1
docker logs trapwatch-cowrie --tail 50
```

## Safety

- The local setup is bound to `127.0.0.1` and is not exposed to the internet.
- The live honeypot will run only on an isolated cloud server with no personal or production data.
- No real passwords or secret keys are stored in this repository.

## Author

omkar — MCA in Cyber Security (Final Year)