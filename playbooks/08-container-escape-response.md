# IR Playbook 08 — Container Compromise & Breakout Response

## 1. Containment Without Destroying Evidence
```bash
# Pause (do not kill/rm) to preserve filesystem & process state
docker pause <container_id>

# Disconnect from bridge/overlay networks immediately
docker network disconnect <network_name> <container_id>
```

## 2. Volatile & Filesystem Triage
```bash
docker diff <container_id>
docker logs --timestamps <container_id> > container_logs.txt
docker inspect <container_id> > container_inspect.json
docker export <container_id> | gzip > container_fs.tar.gz
sha256sum container_fs.tar.gz > container_fs.tar.gz.sha256
```

## 3. Eradication & Hardening
- Verify host kernel & `/var/run/docker.sock` access logs for signs of host breakout.
- Rebuild from signed/pinned image digest, enforce `read_only: true`, `cap_drop: [ALL]`, non-root `USER`, and `no-new-privileges:true`.
