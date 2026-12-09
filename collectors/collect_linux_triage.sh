#!/usr/bin/env bash
# =============================================================================
# collect_linux_triage.sh — Non-destructive Linux DFIR Live Triage Collector
# Archives volatile host artifacts with a SHA-256 chain-of-custody manifest.
# =============================================================================
set -Euo pipefail

OUT_DIR="${1:-/tmp/dfir_$(hostname -s)_$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT_DIR"

echo "[DFIR] Collecting volatile artifacts into ${OUT_DIR} ..."
date -u '+%Y-%m-%dT%H:%M:%SZ' > "${OUT_DIR}/collected_utc.txt"
uname -a > "${OUT_DIR}/uname.txt"
ps auxwwf > "${OUT_DIR}/processes.txt"
ss -tulpn > "${OUT_DIR}/sockets.txt" 2>/dev/null || true
who -a > "${OUT_DIR}/logged_in_users.txt" 2>/dev/null || true
last -n 50 > "${OUT_DIR}/last_logins.txt" 2>/dev/null || true
ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null > "${OUT_DIR}/cron_listing.txt" || true

# Snapshot authorized_keys paths & fingerprints (never private keys)
find /root /home -maxdepth 3 -name authorized_keys 2>/dev/null | while read -r kf; do
  echo "=== ${kf} ===" >> "${OUT_DIR}/ssh_authorized_keys.txt"
  cat "$kf" >> "${OUT_DIR}/ssh_authorized_keys.txt" 2>/dev/null || true
done

# Recent auth logs (last 500 lines)
for lf in /var/log/auth.log /var/log/secure; do
  if [[ -r "$lf" ]]; then
    tail -n 500 "$lf" > "${OUT_DIR}/$(basename "$lf").tail"
  fi
done

ARCHIVE="${OUT_DIR}.tar.gz"
tar -czf "$ARCHIVE" -C "$(dirname "$OUT_DIR")" "$(basename "$OUT_DIR")"
sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"
chmod 600 "$ARCHIVE" "${ARCHIVE}.sha256"

echo "[DFIR] Triage archive ready: ${ARCHIVE}"
cat "${ARCHIVE}.sha256"
