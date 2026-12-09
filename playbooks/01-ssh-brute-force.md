# IR Playbook 01 — SSH Brute-Force & Unauthorized Access

## 1. Triage & Identification
- Confirm source IP(s), targeted usernames, and whether any `Accepted publickey` / `Accepted password` event followed failed attempts.
- Cross-check source IP in Wazuh SIEM / firewall logs (`198.51.100.x` example).

## 2. Containment
- Block offending source IP at edge firewall (FortiGate/pfSense) and host firewall (`sudo ufw insert 1 deny from <IP>`).
- Verify `fail2ban-client status sshd` is active.
- If a login succeeded: isolate host VLAN, terminate active sessions (`pkill -KILL -u <user>`), and preserve `/var/log/auth.log`.

## 3. Eradication & Recovery
- Inspect `/root/.ssh/authorized_keys` and `/home/*/.ssh/authorized_keys` for rogue keys.
- Rotate compromised SSH keys/passwords and enforce `PasswordAuthentication no` + `PermitRootLogin no`.
- Run `./collectors/collect_linux_triage.sh` to archive evidence before returning the host to production.
