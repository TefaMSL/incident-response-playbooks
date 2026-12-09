# IR Playbook 03 — Compromised Active Directory Account

## 1. Containment
- Disable account (`Disable-ADAccount`) and revoke active Kerberos TGTs / Entra ID refresh tokens.
- Review Event IDs `4624` (Logon), `4625` (Failed Logon), `4720` (User Created), and `4728`/`4732` (Group Membership Change).

## 2. Investigation & Eradication
- Check if the account modified GPOs, scheduled tasks, or added inbox forwarding rules.
- Force password reset with a high-entropy passphrase and verify MFA enrollment before re-enabling.
