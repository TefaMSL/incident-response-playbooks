# IR Playbook 02 — Ransomware Rapid Containment

## 1. Immediate Isolation (First 10 Minutes)
- **Do NOT power off** infected hosts (preserves volatile RAM artifacts).
- Disconnect host network adapter or move switch port to quarantine VLAN (`vlan 999`).
- Block SMB (`TCP 445`) lateral movement across workstation VLANs at the core firewall.

## 2. Protect Backups & Identity
- Verify **immutable backup repositories** (e.g., Veeam Hardened Repository) are intact and isolated.
- Disable suspected compromised admin accounts in AD and reset `krbtgt` twice if Domain Admin compromise is confirmed.

## 3. Triage & Recovery
- Collect DFIR bundle via `Collect-WindowsTriage.ps1`.
- Rebuild affected endpoints from golden images; restore verified clean data from immutable backups.
