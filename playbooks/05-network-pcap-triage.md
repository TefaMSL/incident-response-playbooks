# IR Playbook 05 — Network PCAP Capture & Lateral Movement Triage

## 1. Non-Disruptive Packet Capture (Linux / Firewall)
```bash
# Capture suspicious host traffic (rotated every 100 MB, max 5 files)
sudo tcpdump -i any -s 0 -C 100 -W 5 -w /tmp/ir_capture.pcap host 198.51.100.66
```

## 2. Fast Triage with `tshark`
```bash
# Top talkers & conversations
tshark -r /tmp/ir_capture.pcap -q -z conv,ip

# DNS queries (spot C2 beaconing / DGA domains)
tshark -r /tmp/ir_capture.pcap -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name | sort | uniq -c | sort -nr | head -n 25

# TLS SNI hostnames
tshark -r /tmp/ir_capture.pcap -Y "tls.handshake.extensions_server_name" -T fields -e ip.dst -e tls.handshake.extensions_server_name | sort -u
```

## 3. Containment & Handoff
- Generate SHA-256 hash of `.pcap` files before moving to the evidence vault.
- Block confirmed C2 IPs/domains at FortiGate/pfSense and DNS resolver.
