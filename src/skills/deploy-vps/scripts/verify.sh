#!/usr/bin/env bash
# Phase 4 — verify hardening + monitoring is complete on this VPS
# Exit 0 if all pass, non-zero if any fail.
set +e

PASS=0
FAIL=0
WARN=0

check() {
  local name="$1"
  local result="$2"
  local detail="${3:-}"
  if [ "$result" = "pass" ]; then
    printf "  ✅ %-40s %s\n" "$name" "$detail"
    PASS=$((PASS+1))
  elif [ "$result" = "warn" ]; then
    printf "  🟡 %-40s %s\n" "$name" "$detail"
    WARN=$((WARN+1))
  else
    printf "  ❌ %-40s %s\n" "$name" "$detail"
    FAIL=$((FAIL+1))
  fi
}

echo "=== deploy-vps verify on $(hostname) ==="
echo

# 1) SSH on port 2222 only
SSH_PORT=$(grep -E "^Port " /etc/ssh/sshd_config | awk '{print $2}' | tail -1)
[ "$SSH_PORT" = "2222" ] && check "SSH on port 2222" pass || check "SSH on port 2222" fail "current: $SSH_PORT"

# 2) Password auth disabled
PWAUTH=$(grep -E "^PasswordAuthentication " /etc/ssh/sshd_config | awk '{print $2}' | tail -1)
[ "$PWAUTH" = "no" ] && check "PasswordAuthentication=no" pass || check "PasswordAuthentication=no" fail "current: $PWAUTH"

# 3) UFW active
UFW_ACTIVE=$(ufw status 2>/dev/null | head -1 | awk '{print $2}')
[ "$UFW_ACTIVE" = "active" ] && check "UFW active" pass || check "UFW active" fail "current: $UFW_ACTIVE"

# 4) UFW default deny incoming
DENY=$(ufw status verbose 2>/dev/null | grep "Default:" | grep -c "deny (incoming)")
[ "$DENY" = "1" ] && check "UFW default deny incoming" pass || check "UFW default deny incoming" fail

# 5) iptables INPUT explicitly allows 2222
iptables -L INPUT -n 2>/dev/null | grep -q "dpt:2222" && check "iptables ACCEPT 2222" pass || check "iptables ACCEPT 2222" warn "may rely on UFW chain"

# 6) Services
for svc in fail2ban auditd unattended-upgrades clamav-freshclam; do
  ACTIVE=$(systemctl is-active "$svc" 2>/dev/null)
  [ "$ACTIVE" = "active" ] && check "$svc active" pass || check "$svc active" fail "current: $ACTIVE"
done

# 7) Tailscale
if which tailscale >/dev/null 2>&1; then
  TS=$(tailscale status 2>/dev/null | head -1 | awk '{print $1}')
  [ -n "$TS" ] && check "Tailscale connected" pass "ip=$TS" || check "Tailscale connected" warn "installed but not up"
else
  check "Tailscale installed" fail "run: curl -fsSL https://tailscale.com/install.sh | sh"
fi

# 8) Ira pubkey present
if [ -f ~/.ssh/authorized_keys ] && grep -q "root@ira" ~/.ssh/authorized_keys 2>/dev/null; then
  check "Ira monitor pubkey added" pass
else
  check "Ira monitor pubkey added" warn "see Phase 3"
fi

# 9) fail2ban whitelists Ira IP
if grep -q "139.180.144.120" /etc/fail2ban/jail.local 2>/dev/null; then
  check "fail2ban whitelist Ira IP" pass
else
  check "fail2ban whitelist Ira IP" fail "see Phase 3"
fi

# 10) Backup cron present (check user crontab + /etc/cron.d/ + /etc/cron.daily/)
if crontab -l 2>/dev/null | grep -qE "backup|rclone|pg_dump|restic"; then
  check "Backup cron exists" pass "user crontab"
elif ls /etc/cron.d/ 2>/dev/null | grep -qiE "backup|restic|rclone"; then
  check "Backup cron exists" pass "/etc/cron.d/"
elif ls /etc/cron.daily/ 2>/dev/null | grep -qiE "backup|restic|rclone"; then
  check "Backup cron exists" pass "/etc/cron.daily/"
else
  check "Backup cron exists" fail "see Phase 5 — REQUIRED before deploy is 'done'"
fi

# 11) rclone configured
if [ -f /root/.config/rclone/rclone.conf ]; then
  check "rclone configured" pass
else
  check "rclone configured" fail "see Phase 5b/5c"
fi

# 12) Postfix loopback
if which postconf >/dev/null 2>&1; then
  IF=$(postconf -h inet_interfaces 2>/dev/null)
  if [ "$IF" = "loopback-only" ] || [ -z "$IF" ]; then
    check "postfix loopback-only" pass
  else
    check "postfix loopback-only" warn "current: $IF"
  fi
fi

# 13) Reboot needed?
[ -f /var/run/reboot-required ] && check "no pending reboot" warn "REBOOT_REQUIRED" || check "no pending reboot" pass

# 14) Pending packages
PKG=$(apt list --upgradable 2>/dev/null | grep -v Listing | wc -l)
[ "$PKG" -eq 0 ] && check "all packages up-to-date" pass || check "all packages up-to-date" warn "$PKG pending"

echo
echo "=== summary: $PASS pass, $WARN warn, $FAIL fail ==="
[ "$FAIL" -eq 0 ] && exit 0 || exit 1
