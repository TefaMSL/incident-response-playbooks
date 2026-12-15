# IR Playbook 07 — Web Application Compromise & Webshell Removal

## 1. Containment & Preservation
- Place the application behind a maintenance page or Cloudflare Under Attack / WAF block rule.
- Snapshot web server access/error logs (`/var/log/nginx/`, `/var/log/apache2/`) and preserve modified files with timestamps (`stat`) before deleting.

## 2. Webshell Hunting
```bash
# Scan webroot with YARA rules
yara -r rules/yara/webshell_generic.yar /var/www/html

# Find recently modified PHP/JSP/ASPX files in the last 7 days
find /var/www/html -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' \) -mtime -7 -ls
```

## 3. Eradication & Hardening
- Redeploy the application cleanly from verified Git source rather than patching in place.
- Rotate all database passwords, `.env` secrets, JWT signing keys, and API tokens.
- Enforce non-executable upload directories and restrictive `open_basedir` / filesystem permissions.
