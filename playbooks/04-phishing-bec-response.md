# IR Playbook 04 — Phishing & Business Email Compromise (BEC)

## 1. Containment (First 15 Minutes)
- Revoke all active sign-in sessions and refresh tokens (Entra ID / Google Workspace Admin).
- Reset user password and verify MFA methods (remove any attacker-registered authenticator/phone).
- Purge phishing message across all mailboxes via Content Search / Gmail Investigation Tool.

## 2. Investigation & Persistence Check
- Audit mailbox forwarding rules, hidden inbox rules (e.g., moving replies to RSS/Deleted Items), and OAuth app consents.
- Review sign-in logs for impossible travel, legacy IMAP/POP logins, and anomalous user agents.

## 3. Hardening & Closure
- Enforce SPF (`-all`), DKIM signing, and DMARC (`p=reject`).
- Block malicious sender domains/IPs at the email gateway and brief affected users.
