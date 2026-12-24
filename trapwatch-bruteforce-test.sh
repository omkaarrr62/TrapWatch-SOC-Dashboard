#!/bin/bash
# Safe local test: 5 wrong passwords against the local Cowrie honeypot only.
for i in 1 2 3 4 5; do
  echo "Wrong login try $i/5"
  expect <<'EOF'
set timeout 10
spawn ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 admin@127.0.0.1
expect {
  -re "(?i)password:" { send "wrong-password-test\r" }
  timeout { exit 0 }
  eof { exit 0 }
}
expect eof
EOF
  sleep 1
done
echo "OK: 5 wrong login try jhale. 20 second thamb aani Telegram/dashboard check kar."
