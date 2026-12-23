# TrapWatch-SOC-Dashboard
Live honeypot and AI-assisted SOC dashboard for detecting and analyzing cyber attacks.
TrapWatch — Live Honeypot + AI SOC Dashboard
TrapWatch is a cyber security project that uses a honeypot to capture attack attempts, analyzes the logs, and presents them in a SOC-style dashboard with alerts.
Problem
Small organizations often do not know who is attacking their servers, what usernames attackers try, or which commands they run after login. TrapWatch records this activity safely in an isolated fake server so it can be analyzed without risking a real system.
How it works
Cowrie honeypot runs as a fake SSH server inside Docker.
Attackers try to log in and run commands, believing it is a real server.
Every login attempt and command is recorded in logs.
Logs are analyzed for brute-force patterns and suspicious behavior.
A dashboard shows attack count, source IPs, targeted usernames, and severity.
High-severity activity triggers an alert.
Tech stack
Docker
Cowrie SSH Honeypot
Wazuh SIEM (planned)
Grafana Dashboard (planned)
Telegram Alerts (planned)
Python for log analysis
Progress
Docker setup on Mac
Cowrie honeypot running locally
Test login as root into the fake server
Verified login and commands in Cowrie logs
Wazuh SIEM integration
Grafana dashboard
Telegram alerts
Cloud deployment on an isolated server
AI incident summary in English and Marathi
Run locally (test only)
docker compose up -d
docker ps
ssh -p 2222 root@127.0.0.1
docker logs trapwatch-cowrie --tail 50
Safety
The local setup is bound to 127.0.0.1 and is not exposed to the internet.
The live honeypot will run only on an isolated cloud server with no personal or production data.
No real passwords or secret keys are stored in this repository.
Author
omkar — MCA in Cyber Security (Final Year)
