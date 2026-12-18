# IR Playbook 09 — DNS Tunneling & Data Exfiltration Response

## 1. Detection Indicators
- Unusually long (> 50 chars) or high-entropy random subdomains targeting a single root domain.
- Spike in `TXT`, `NULL`, or `CNAME` DNS query volume from a single internal host.
- Direct outbound UDP/TCP `53` traffic bypassing internal corporate DNS resolvers.

## 2. Immediate Containment
- Sinkhole the suspicious root domain on internal DNS servers (Windows DNS / Bind / Unbound / Pi-hole).
- Enforce perimeter firewall rule blocking direct outbound port `53` except from authorized DNS forwarders.
- Isolate the originating internal host and run live DFIR triage (`Collect-WindowsTriage.ps1` or `collect_linux_triage.sh`).

## 3. Hardening & Monitoring
- Enable DNS query logging into Wazuh SIEM / Elastic Stack.
- Enforce DNS-over-HTTPS (DoH) egress controls on enterprise firewalls (FortiGate/pfSense).
