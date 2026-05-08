---
name: deploy-vps
description: One-stop best-practice playbook for provisioning a new Linux VPS — covers hardening (SSH/UFW/fail2ban/auditd/clamav/rkhunter/aide/auto-upgrades), Tailscale management plane, Cloudflare tunnel, Ira monitor key, MANDATORY backup setup with restore test, and post-deploy verification. Use when standing up a new VPS, auditing an existing VPS, or onboarding a server before deploying any service. Replaces ad-hoc steps with an ordered, idempotent flow.
---

# deploy-vps — best-practice VPS provisioning playbook

> **Hard rule from Nut**: ห้าม deploy app บน VPS ใหม่ก่อนทำ Phase 1 + 2 + 5 ครบ (harden + tunnel + backup). Backup is **part of deploy**, not a follow-up.

## Phase order (do not skip)

| # | Phase | What it does | Time |
|---|-------|--------------|------|
| 0 | Sanity | iptables INPUT not policy DROP, port 22 reachable | 1 min |
| 1 | Harden | SSH/UFW/fail2ban/auditd/clamav/rkhunter/aide/auto-upgrades | 5 min |
| 2 | Tunnel | Tailscale + (optional) Cloudflare tunnel | 3 min |
| 3 | Monitor | Add Ira pubkey + whitelist Ira IP in fail2ban | 1 min |
| 4 | Verify | Reconnect on second terminal, ufw + iptables sanity | 2 min |
| 5 | **Backup** | Set up automated backup → R2 + verified restore test | 5 min |
| 6 | Notify | Tell Ira + Telegram | 1 min |

Total ~20 min for a fresh VPS to "ready to deploy".

---

## Phase 0 — Sanity (BEFORE running any harden script)

```bash
# On new VPS as root via default port 22:
iptables -L INPUT -n -v | head -3
# If you see "policy DROP 0 packets" + no rules = Vultr/provider sometimes ships VMs broken.
# Quick fix BEFORE harden script:
iptables -P INPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
```

Bootstrap your SSH key first:
```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo "<YOUR_PUBKEY>" >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

---

## Phase 1 — Harden (one-shot script)

Save `scripts/harden.sh` from this skill to `/root/harden.sh` on the VPS, then run:

```bash
bash /root/harden.sh
```

The script:
- Sets SSH to port **2222**, key-only, MaxAuthTries 3, AllowUsers root
- Installs **UFW** (deny incoming, allow outgoing, allow 2222/tcp + tailscale0)
- Installs **fail2ban** with sshd jail + recidive (1-week ban for repeat offenders)
- Enables **unattended-upgrades** (auto security patches)
- Installs **clamav + rkhunter + aide + auditd** with weekly scan cron
- Whitelists Ira VPS IP (139.180.144.120) in fail2ban from day-zero (prevents race-condition lockout)

**STOP** after the script. Do these BEFORE closing the SSH session:
1. Open a **second terminal** and `ssh -p 2222 root@<IP>` — confirm reconnect works
2. Verify UFW allows 2222: `iptables -L INPUT -n | grep -E "policy|2222"`

---

## Phase 2 — Tunnel (Tailscale + optional Cloudflare)

### Tailscale (mandatory — used as management plane)

```bash
curl -fsSL https://tailscale.com/install.sh | sh
tailscale up --ssh
ufw allow in on tailscale0
```

After Tailscale joins:
- Get the Tailscale IP: `tailscale ip -4`
- Add to local `~/.ssh/config` on Nut's Mac:
  ```
  Host <name>
    HostName <100.x.x.x>
    User root
    Port 2222
    IdentityFile ~/.ssh/<key>
    IdentitiesOnly yes
  ```

### Cloudflare tunnel (optional — for web services)

If the VPS will serve web traffic, prefer **Cloudflare tunnel** over public 80/443 (smaller attack surface, free DDoS protection, no firewall rules for ports 80/443).

See `reference_cloudflare_api.md` for the API token. Quick steps:

```bash
# Install
curl -L --output cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
dpkg -i cloudflared.deb

# Create tunnel via API or `cloudflared tunnel create <name>`
# Save credentials JSON to /etc/cloudflared/<TUNNEL_ID>.json
# Write /etc/cloudflared/config.yml:
cat > /etc/cloudflared/config.yml <<'EOF'
tunnel: <TUNNEL_ID>
credentials-file: /etc/cloudflared/<TUNNEL_ID>.json
ingress:
  - hostname: yourapp.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF

# Install as systemd
cloudflared service install
systemctl enable --now cloudflared

# Add DNS CNAME pointing to <TUNNEL_ID>.cfargotunnel.com (proxied=true)
```

**Gotcha**: cloudflared systemd unit must be `Type=simple`, not `Type=notify` (cloudflared doesn't implement notify protocol). Also, if v4 outbound is broken, set `edge-ip-version: "6"` (string, not int) in config.yml.

---

## Phase 3 — Monitor (Ira pubkey)

REQUIRED for every VPS so Ira's `vps-status.sh` cron (10:00/15:00/22:00) can SSH in and report status.

```bash
# On the Mac (or wherever you have ssh access to Ira):
IRA_KEY=$(ssh ira 'cat ~/.ssh/id_ed25519.pub')
echo "$IRA_KEY"   # verify it ends with "root@ira"

# On the new VPS:
echo "<paste IRA_KEY>" >> ~/.ssh/authorized_keys
```

Whitelist Ira's public IP in fail2ban (the `harden.sh` script already does this; if you ran a non-default version, do it manually):

```bash
sed -i 's|^ignoreip = .*|ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 139.180.144.120|' /etc/fail2ban/jail.local
systemctl restart fail2ban
```

---

## Phase 4 — Verify

Run `scripts/verify.sh` from this skill to confirm everything:

```bash
bash /root/verify.sh
```

Must pass all 8 checks:
1. SSH on port 2222 only
2. UFW active, default deny incoming
3. fail2ban running, sshd jail enabled
4. unattended-upgrades active
5. clamav-freshclam active
6. auditd active
7. Tailscale connected
8. iptables INPUT has explicit ACCEPT for 2222

If any fails, fix before Phase 5.

---

## Phase 5 — Backup (MANDATORY before "done")

> **Hard rule**: A VPS is not "deployed" until backup runs + restore test passes. See `feedback_vps_deploy_backup_mandatory.md`.

### 5a. Install rclone

```bash
curl https://rclone.org/install.sh | bash
```

### 5b. Generate R2 credentials (manual — needs CF dashboard)

In Cloudflare dashboard (account that owns the data):
1. R2 → Create bucket: `<vps-name>-backups` (e.g., `vipgarage-backups`)
2. R2 → Manage API tokens → Create token:
   - Permission: **Object Read & Write**
   - Scope: that bucket only
   - Save Access Key ID + Secret Access Key

### 5c. Configure rclone on the VPS

```bash
mkdir -p /root/.config/rclone
cat > /root/.config/rclone/rclone.conf <<EOF
[r2]
type = s3
provider = Cloudflare
access_key_id = <ACCESS_KEY>
secret_access_key = <SECRET_KEY>
endpoint = https://<CF_ACCOUNT_ID>.r2.cloudflarestorage.com
no_check_bucket = true
acl = private
EOF
chmod 600 /root/.config/rclone/rclone.conf
```

> **rclone gotcha**: always `no_check_bucket = true` (or `--s3-no-check-bucket` flag) — rclone v1.60+ does a bucket-level PUT on every upload otherwise. See `feedback_rclone_s3_no_check_bucket.md`.

### 5d. Pick the right backup script template

Use one of `scripts/backup-postgres.sh`, `scripts/backup-sqlite.sh`, or `scripts/backup-files.sh` from this skill, edit the variables at top, then deploy:

```bash
cp scripts/backup-postgres.sh /opt/scripts/backup.sh
chmod +x /opt/scripts/backup.sh
mkdir -p /var/backups/<service-name>
/opt/scripts/backup.sh   # run once
```

### 5e. Verify with restore test

For Postgres:
```bash
DUMP=$(ls -t /var/backups/<svc>/*.dump.gz | head -1)
gunzip -c "$DUMP" | pg_restore --list | head -20   # must show table list
```

For SQLite:
```bash
DUMP=$(ls -t /var/backups/<svc>/*.db.gz | head -1)
gunzip -c "$DUMP" | sqlite3 :memory: ".tables"   # must list tables
```

### 5f. Install daily cron

```bash
(crontab -l 2>/dev/null; echo "0 4 * * * /opt/scripts/backup.sh >> /var/log/<svc>-backup.log 2>&1") | crontab -
crontab -l | grep backup
```

### 5g. Verify R2 upload after first run

```bash
rclone ls r2:<bucket>/ | tail -5
```

---

## Phase 6 — Notify

```bash
# On the Mac:
maw hey ira "From: iris-oracle | RE: New VPS | DONE: <name> hardened+monitored+backed-up — IP=<v4> port=2222 hostname=<...> tailscale=<100.x.x.x> backup=r2:<bucket>"
```

Send Telegram notification with status + URL to Nut.

Update `reference_vps_inventory.md` with the new VPS row.

---

## When auditing existing VPS (instead of fresh deploy)

```bash
bash scripts/audit.sh   # read-only — runs all checks, prints what's missing
```

Then for each missing piece, jump to that phase above.

---

## Files in this skill

| File | Purpose |
|------|---------|
| `SKILL.md` | This playbook |
| `scripts/harden.sh` | Phase 1 — full hardening one-shot |
| `scripts/audit.sh` | Read-only audit of an existing VPS |
| `scripts/verify.sh` | Phase 4 — confirms hardening complete |
| `scripts/backup-postgres.sh` | Postgres pg_dump → R2 daily |
| `scripts/backup-sqlite.sh` | SQLite .backup → R2 daily |
| `scripts/backup-files.sh` | rsync/rclone files → R2 daily |

---

## Related memory

- `reference_vps_hardening_checklist.md` — canonical hardening reference (synced with `scripts/harden.sh`)
- `feedback_vps_deploy_backup_mandatory.md` — backup-before-done rule
- `feedback_vps_provision_must_harden.md` — harden-first rule (vip-garage XMRig incident)
- `feedback_rclone_s3_no_check_bucket.md` — rclone R2 gotcha
- `reference_ira_vps_deployment_pattern.md` — service deployment pattern (after Phase 1-6 done)
- `reference_cloudflare_api.md` — CF tunnel + DNS token
- `reference_vps_inventory.md` — current state of every VPS Iris manages
