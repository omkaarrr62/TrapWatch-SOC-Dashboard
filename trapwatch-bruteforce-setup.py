#!/usr/bin/env python3
"""Add a TrapWatch brute-force correlation rule to local Wazuh rules."""

import sys
from pathlib import Path

RULE = '''
  <rule id="100104" level="12" frequency="5" timeframe="120">
    <if_matched_sid>100101</if_matched_sid>
    <same_source_ip />
    <description>TrapWatch: Possible brute-force attack on honeypot</description>
    <group>trapwatch,brute_force,</group>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
'''


def main() -> int:
    rules = Path.cwd() / "config" / "trapwatch" / "local_rules.xml"
    if not rules.exists():
        print("ERROR: local_rules.xml sapadli nahi.")
        print("Hi file wazuh-docker/single-node folder madhe run kar.")
        return 1
    text = rules.read_text(encoding="utf-8")
    if 'id="100104"' in text:
        print("OK: Brute-force rule aadhich aahe.")
        return 0
    if "</group>" not in text:
        print("ERROR: Rules file cha shevat sapadla nahi.")
        return 1
    backup = rules.with_suffix(".xml.bak")
    backup.write_text(text, encoding="utf-8")
    updated = text.rsplit("</group>", 1)[0] + RULE + "</group>\n"
    rules.write_text(updated, encoding="utf-8")
    print("OK: Brute-force rule add jhala.")
    print("5 failed login 2 minute madhe aale tar Level 12 alert yeil.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
