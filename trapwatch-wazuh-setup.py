#!/usr/bin/env python3
"""TrapWatch: connect Cowrie honeypot logs to the local Wazuh manager.

Run this file from inside the wazuh-docker/single-node folder:
    python3 trapwatch-wazuh-setup.py

It only writes local config files. It does not start or stop containers.
"""

from pathlib import Path
import shutil
import sys

ROOT = Path.cwd()
MANAGER_CONF = ROOT / "config" / "wazuh_cluster" / "wazuh_manager.conf"
OVERRIDE = ROOT / "docker-compose.override.yml"
RULES_DIR = ROOT / "config" / "trapwatch"
RULES = RULES_DIR / "local_rules.xml"

LOCALFILE = """
  <!-- TrapWatch: Cowrie honeypot logs -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/cowrie/log/cowrie/cowrie.json</location>
  </localfile>
"""

OVERRIDE_CONTENT = """# TrapWatch integration: give the Wazuh manager read-only access
# to the Cowrie honeypot log volume and load TrapWatch alert rules.
services:
  wazuh.manager:
    volumes:
      - trapwatch_cowrie_var:/var/log/cowrie:ro
      - ./config/trapwatch/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro

volumes:
  trapwatch_cowrie_var:
    external: true
    name: trapwatch_cowrie-var
"""

RULES_CONTENT = """<!-- TrapWatch custom rules for Cowrie honeypot events -->
<group name="trapwatch,cowrie,">

  <rule id="100100" level="3">
    <decoded_as>json</decoded_as>
    <field name="eventid">cowrie\\.session\\.connect</field>
    <description>TrapWatch: New connection to honeypot</description>
    <group>honeypot_connection,</group>
  </rule>

  <rule id="100101" level="6">
    <decoded_as>json</decoded_as>
    <field name="eventid">cowrie\\.login\\.failed</field>
    <description>TrapWatch: Failed login attempt on honeypot</description>
    <group>authentication_failed,honeypot_login,</group>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>

  <rule id="100102" level="10">
    <decoded_as>json</decoded_as>
    <field name="eventid">cowrie\\.login\\.success</field>
    <description>TrapWatch: Successful login on honeypot</description>
    <group>authentication_success,honeypot_login,</group>
    <mitre>
      <id>T1078</id>
    </mitre>
  </rule>

  <rule id="100103" level="8">
    <decoded_as>json</decoded_as>
    <field name="eventid">cowrie\\.command\\.input</field>
    <description>TrapWatch: Command executed on honeypot</description>
    <group>honeypot_command,</group>
    <mitre>
      <id>T1059</id>
    </mitre>
  </rule>

</group>
"""


def main() -> int:
    if not MANAGER_CONF.exists():
        print("ERROR: config/wazuh_cluster/wazuh_manager.conf sapadli nahi.")
        print("Hi file wazuh-docker/single-node folder madhe thevun parat run kar.")
        return 1

    # 1. Docker Compose override: shared read-only Cowrie volume + rules.
    OVERRIDE.write_text(OVERRIDE_CONTENT, encoding="utf-8")
    print(f"OK: {OVERRIDE.name} banavli")

    # 2. Custom TrapWatch alert rules.
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    RULES.write_text(RULES_CONTENT, encoding="utf-8")
    print(f"OK: {RULES.relative_to(ROOT)} banavli")

    # 3. Tell the Wazuh manager to read cowrie.json (only once).
    conf = MANAGER_CONF.read_text(encoding="utf-8")
    if "/var/log/cowrie/log/cowrie/cowrie.json" in conf:
        print("OK: Cowrie log aadhi pasun config madhe aahe")
    else:
        if "</ossec_config>" not in conf:
            print("ERROR: wazuh_manager.conf madhe </ossec_config> sapadle nahi.")
            return 1
        backup = MANAGER_CONF.with_suffix(".conf.trapwatch-backup")
        shutil.copy2(MANAGER_CONF, backup)
        conf = conf.replace("</ossec_config>", LOCALFILE + "</ossec_config>", 1)
        MANAGER_CONF.write_text(conf, encoding="utf-8")
        print("OK: Cowrie log Wazuh config madhe takla")
        print(f"OK: Backup thevla: {backup.name}")

    print()
    print("Pudhcha step:")
    print("  docker compose up -d wazuh.manager")
    return 0


if __name__ == "__main__":
    sys.exit(main())
