#!/usr/bin/env bash
# Phase 1 — One-shot VPS hardening
# Idempotent: safe to re-run. Run as root.
#
# DOES: SSH 2222 + key-only, UFW, fail2ban + recidive, unattended-upgrades,
#       clamav + rkhunter + aide + auditd, weekly security scan cron,
#       Ira IP whitelist in fail2ban.
#
# AFTER: Open second terminal, ssh -p 2222 root@<IP>, verify before closing.

set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "Run as root"; exit 1; }

IRA_IP="${IRA_IP:-139.180.144.120}"

echo "=== 0) sanity: iptables + apt update ==="
iptables -P INPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
apt-get update -qq

echo "=== 1) SSH harden (port 2222, key-only) ==="
sed -i 's/^#*Port .*/Port 2222/' /etc/ssh/sshd_config
grep -q '^Port 2222' /etc/ssh/sshd_config || echo 'Port 2222' >> /etc/ssh/sshd_config
sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#*ChallengeResponseAuthentication.*/ChallengeResponseAuthentication no/' /etc/ssh/sshd_config
grep -q '^MaxAuthTries' /etc/ssh/sshd_config && sed -i 's/^MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config || echo 'MaxAuthTries 3' >> /etc/ssh/sshd_config
grep -q '^AllowUsers' /etc/ssh/sshd_config || echo 'AllowUsers root' >> /etc/ssh/sshd_config
sshd -t && systemctl reload ssh

echo "=== 2) UFW (deny in, allow out, only 2222 + tailscale) ==="
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ufw
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw allow 2222/tcp comment 'SSH'
ufw allow in on tailscale0 2>/dev/null || true   # Tailscale interface (added later in Phase 2)
ufw --force enable

echo "=== 3) fail2ban (with Ira IP whitelist) ==="
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y fail2ban
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime = 24h
findtime = 10m
maxretry = 3
backend = systemd
ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 ${IRA_IP}

[sshd]
enabled = true
port = 2222
EOF
cat > /etc/fail2ban/jail.d/recidive.conf <<EOF
[recidive]
enabled = true
bantime = 1w
findtime = 1d
maxretry = 5
EOF
systemctl enable --now fail2ban

echo "=== 4) Auto security updates ==="
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y unattended-upgrades
cat > /etc/apt/apt.conf.d/20auto-upgrades <<EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
systemctl enable --now unattended-upgrades

echo "=== 5) AV + rootkit + integrity + audit ==="
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y \
  clamav clamav-daemon rkhunter aide aide-common auditd
systemctl enable --now clamav-freshclam
sed -i 's|^MIRRORS_MODE=.*|MIRRORS_MODE=0|;s|^WEB_CMD=.*|WEB_CMD=""|;s|^UPDATE_MIRRORS=.*|UPDATE_MIRRORS=1|' /etc/rkhunter.conf 2>/dev/null || true
rkhunter --update >/dev/null 2>&1 || true
rkhunter --propupd --quiet 2>/dev/null || true
nohup aideinit --yes --force >/var/log/aideinit.log 2>&1 &
disown

cat > /etc/audit/rules.d/hardening.rules <<EOF
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /root/.ssh -p wa -k root_ssh
-w /etc/cron.d -p wa -k cron_changes
-w /etc/systemd/system -p wa -k systemd_changes
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec
EOF
augenrules --load 2>/dev/null || true
systemctl enable --now auditd

echo "=== 6) Weekly security scan cron ==="
cat > /etc/cron.weekly/security-scan <<'CRON_EOF'
#!/bin/bash
LOG=/var/log/security-weekly.log
{
  echo "=== $(date) ==="
  rkhunter --check --skip-keypress --report-warnings-only 2>&1
  aide --config=/etc/aide/aide.conf --check 2>&1 | tail -20
  clamscan -r --infected /opt /root /home 2>&1 | tail -10
} >> $LOG 2>&1
CRON_EOF
chmod +x /etc/cron.weekly/security-scan

echo "=== 7) Postfix lock to loopback (no public smtp) ==="
if which postconf >/dev/null 2>&1; then
  postconf -e "inet_interfaces = loopback-only"
  systemctl restart postfix 2>/dev/null || true
fi

echo "=== 8) Final state ==="
ufw status verbose | head -15
for s in fail2ban auditd unattended-upgrades clamav-freshclam; do
  printf '  %-22s %s\n' "$s" "$(systemctl is-active $s)"
done
echo
echo '⚠️  TEST SSH 2222 from another shell BEFORE closing this session!'
echo '⚠️  Then proceed: Phase 2 (Tailscale + Cloudflare tunnel) → Phase 3 (Ira pubkey) → Phase 5 (Backup)'
