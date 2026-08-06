#!/usr/bin/env bash
# Phase 1 — new-host security baseline. Run as root; do not apply blindly to production.
# Leaves bootstrap root key access temporarily. Phase 2 removes it after private SSH succeeds.
set -euo pipefail

[ "$EUID" -eq 0 ] || { echo "Run as root" >&2; exit 1; }

ADMIN_USER="${ADMIN_USER:-ops}"
if [[ ! "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || [ "$ADMIN_USER" = root ]; then
  echo "ADMIN_USER must be a valid non-root Linux account name" >&2
  exit 1
fi
if [ ! -s /root/.ssh/authorized_keys ]; then
  echo "Bootstrap root authorized_keys is missing; refusing to risk SSH lockout" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "=== 0) packages and named administrator ==="
apt-get update -qq
apt-get install -qq -y \
  sudo ufw fail2ban unattended-upgrades \
  clamav clamav-daemon rkhunter aide aide-common auditd

if ! id "$ADMIN_USER" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$ADMIN_USER"
fi
usermod -aG sudo "$ADMIN_USER"
install -d -o "$ADMIN_USER" -g "$ADMIN_USER" -m 0700 "/home/${ADMIN_USER}/.ssh"
if [ ! -s "/home/${ADMIN_USER}/.ssh/authorized_keys" ]; then
  install -o "$ADMIN_USER" -g "$ADMIN_USER" -m 0600 \
    /root/.ssh/authorized_keys "/home/${ADMIN_USER}/.ssh/authorized_keys"
fi
install -m 0440 /dev/null "/etc/sudoers.d/90-${ADMIN_USER}"
printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$ADMIN_USER" > "/etc/sudoers.d/90-${ADMIN_USER}"
visudo -cf "/etc/sudoers.d/90-${ADMIN_USER}" >/dev/null

echo "=== 1) SSH bootstrap hardening ==="
SSH_DROPIN=/etc/ssh/sshd_config.d/99-iris-hardening.conf
if [ ! -e "${SSH_DROPIN}.pre-iris" ]; then
  if [ -e "$SSH_DROPIN" ]; then
    cp -a "$SSH_DROPIN" "${SSH_DROPIN}.pre-iris"
  else
    install -m 0600 /dev/null "${SSH_DROPIN}.pre-iris"
  fi
fi
cat > "$SSH_DROPIN" <<EOF
Port 2222
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
PermitRootLogin prohibit-password
MaxAuthTries 3
LoginGraceTime 30
AllowUsers root ${ADMIN_USER}
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
EOF
chmod 0600 "$SSH_DROPIN"
sshd -t
systemctl reload ssh

echo "=== 2) UFW default-deny with temporary public SSH cutover rule ==="
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw allow 2222/tcp comment 'TEMP SSH cutover - remove after Tailscale verification'
ufw --force enable

echo "=== 3) fail2ban sshd and recidive ==="
cat > /etc/fail2ban/jail.d/99-iris-hardening.local <<'EOF'
[DEFAULT]
bantime = 24h
findtime = 10m
maxretry = 3
backend = systemd
ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10

[sshd]
enabled = true
port = 2222

[recidive]
enabled = true
bantime = 1w
findtime = 1d
maxretry = 5
EOF
systemctl enable --now fail2ban

echo "=== 4) automatic security updates ==="
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
systemctl enable --now unattended-upgrades

echo "=== 5) kernel and network baseline ==="
cat > /etc/sysctl.d/99-iris-hardening.conf <<'EOF'
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 2
fs.protected_fifos = 2
fs.protected_hardlinks = 1
fs.protected_regular = 2
fs.protected_symlinks = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
sysctl --system >/dev/null

echo "=== 6) audit, integrity, malware, and rootkit baseline ==="
systemctl enable --now clamav-freshclam auditd
sed -i 's|^MIRRORS_MODE=.*|MIRRORS_MODE=0|;s|^WEB_CMD=.*|WEB_CMD=""|;s|^UPDATE_MIRRORS=.*|UPDATE_MIRRORS=1|' /etc/rkhunter.conf 2>/dev/null || true
rkhunter --update >/dev/null 2>&1 || true
rkhunter --propupd --quiet 2>/dev/null || true

cat > /etc/audit/rules.d/99-iris-hardening.rules <<EOF
-w /etc/passwd -p wa -k identity_changes
-w /etc/group -p wa -k identity_changes
-w /etc/shadow -p wa -k identity_changes
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes
-w /etc/ssh/ -p wa -k sshd_changes
-w /root/.ssh/ -p wa -k ssh_keys
-w /home/${ADMIN_USER}/.ssh/ -p wa -k ssh_keys
-w /etc/cron.d/ -p wa -k cron_changes
-w /etc/systemd/system/ -p wa -k systemd_changes
-w /opt/scripts/ -p wa -k operations_scripts
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec
EOF
augenrules --load >/dev/null

if [ ! -s /var/lib/aide/aide.db ] && [ ! -s /var/lib/aide/aide.db.gz ]; then
  aideinit --yes --force
fi

cat > /etc/cron.weekly/security-scan <<'EOF'
#!/usr/bin/env bash
set -u
exec 9>/run/lock/iris-security-scan.lock
flock -n 9 || exit 0
LOG=/var/log/security-weekly.log
{
  echo "=== $(date -Iseconds) ==="
  nice -n 15 ionice -c3 rkhunter --check --skip-keypress --report-warnings-only 2>&1
  nice -n 15 ionice -c3 aide --config=/etc/aide/aide.conf --check 2>&1 | tail -50
  nice -n 15 ionice -c3 clamscan -r --infected /opt /root /home 2>&1 | tail -30
} >> "$LOG" 2>&1
EOF
chmod 0750 /etc/cron.weekly/security-scan

echo "=== 7) persistent bounded journal ==="
install -d -m 0755 /etc/systemd/journald.conf.d /var/log/journal
cat > /etc/systemd/journald.conf.d/99-iris-persistent.conf <<'EOF'
[Journal]
Storage=persistent
Compress=yes
SystemMaxUse=500M
MaxRetentionSec=90day
EOF
systemctl restart systemd-journald

echo "=== 8) lock Postfix to loopback when installed ==="
if command -v postconf >/dev/null 2>&1; then
  postconf -e 'inet_interfaces = loopback-only'
  systemctl restart postfix 2>/dev/null || true
fi

echo "=== 9) completion sensors ==="
sshd -T | grep -E '^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|x11forwarding|allowtcpforwarding|allowagentforwarding|allowusers) '
ufw status verbose | head -20
for svc in fail2ban auditd unattended-upgrades clamav-freshclam; do
  printf '  %-22s %s\n' "$svc" "$(systemctl is-active "$svc")"
done
echo
echo "TEST ssh -p 2222 ${ADMIN_USER}@<PUBLIC_IP> AND sudo -n true from a second shell."
echo "Keep the root bootstrap session open until Tailscale SSH passes and Phase 2 disables root/public SSH."
