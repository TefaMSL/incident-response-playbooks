# Incident Response Playbooks, DFIR Triage & Detection Rules

![Python](https://img.shields.io/badge/Python-DFIR%20Timeline-3776AB?logo=python&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-Windows%20Triage-5391FE?logo=powershell&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-Linux%20Triage-4EAA25?logo=gnubash&logoColor=white)
![NIST](https://img.shields.io/badge/NIST-SP%20800--61-0A7B73)
![License](https://img.shields.io/badge/license-MIT-green)

Practical **Blue-Team Incident Response (IR)** playbooks, live **Windows & Linux DFIR triage collectors** with SHA-256 chain-of-custody hashing, **Sigma / YARA** detection rules, and a **Python forensic timeline merger**.

## Contents

| Folder | Description |
| :--- | :--- |
| `playbooks/` | NIST SP 800-61 step-by-step IR runbooks (`01-ssh-brute-force.md`, `02-ransomware-containment.md`, `03-compromised-ad-account.md`). |
| `collectors/Collect-WindowsTriage.ps1` | Non-destructive Windows DFIR collector: running processes, network connections, scheduled tasks, Run keys, recent Security logons, archived with SHA-256. |
| `collectors/collect_linux_triage.sh` | Non-destructive Linux DFIR collector: `ps aux`, `ss -tulpn`, crontabs, SSH `authorized_keys`, recent auth logs, archived with SHA-256 manifest. |
| `tools/ir_timeline_merger.py` | Merges multi-source JSONL incident logs into a unified chronological UTC timeline with severity filtering and unit tests. |
| `rules/` | Defensive **Sigma** (`suspicious_powershell_encoded.yml`) and **YARA** (`webshell_generic.yar`) detection signatures. |

## Quick Start

```bash
# Run forensic timeline merger unit tests
python3 -m unittest discover -s tests -v

# Collect Linux DFIR triage bundle
sudo ./collectors/collect_linux_triage.sh /tmp/ir_case_001

# Collect Windows DFIR triage bundle (elevated PowerShell)
.\collectors\Collect-WindowsTriage.ps1 -CaseId "IR-2026-001"
```

## License

[MIT](./LICENSE)
