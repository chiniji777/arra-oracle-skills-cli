#!/usr/bin/env bash
# Final host, management, evidence, and backup gate. Exit non-zero on any failed requirement.
# `check` always returns success; the compact condition form cannot fall through to both branches.
# shellcheck disable=SC2015
set +e

PASS=0
FAIL=0
WARN=0
ADMIN_USER="${ADMIN_USER:-ops}"
STATE_DIR=/var/lib/vps-security

check() {
  local name="$1" result="$2" detail="${3:-}"
  case "$result" in
    pass) printf '  PASS %-42s %s\n' "$name" "$detail"; PASS=$((PASS+1)) ;;
    warn) printf '  WARN %-42s %s\n' "$name" "$detail"; WARN=$((WARN+1)) ;;
    *)    printf '  FAIL %-42s %s\n' "$name" "$detail"; FAIL=$((FAIL+1)) ;;
  esac
}

echo "=== deploy-vps final verify on $(hostname) ==="

SSHD_EFFECTIVE=$(sshd -T 2>/dev/null)
ssh_value() { awk -v key="$1" '$1 == key {print $2; exit}' <<< "$SSHD_EFFECTIVE"; }

[ "$(ssh_value port)" = 2222 ] && check "SSH port 2222" pass || check "SSH port 2222" fail "current=$(ssh_value port)"
[ "$(ssh_value passwordauthentication)" = no ] && check "SSH password authentication disabled" pass || check "SSH password authentication disabled" fail
[ "$(ssh_value kbdinteractiveauthentication)" = no ] && check "SSH interactive authentication disabled" pass || check "SSH interactive authentication disabled" fail
[ "$(ssh_value permitrootlogin)" = no ] && check "direct root SSH disabled" pass || check "direct root SSH disabled" fail "current=$(ssh_value permitrootlogin)"
[ "$(ssh_value x11forwarding)" = no ] && check "SSH X11 forwarding disabled" pass || check "SSH X11 forwarding disabled" fail
[ "$(ssh_value allowtcpforwarding)" = no ] && check "SSH TCP forwarding disabled" pass || check "SSH TCP forwarding disabled" fail
[ "$(ssh_value allowagentforwarding)" = no ] && check "SSH agent forwarding disabled" pass || check "SSH agent forwarding disabled" fail

if id "$ADMIN_USER" >/dev/null 2>&1; then
  check "named administrator exists" pass "$ADMIN_USER"
else
  check "named administrator exists" fail "$ADMIN_USER missing"
fi
ADMIN_KEYS="/home/${ADMIN_USER}/.ssh/authorized_keys"
if [ -s "$ADMIN_KEYS" ] && [ "$(stat -c %a "$ADMIN_KEYS" 2>/dev/null)" = 600 ]; then
  check "administrator keys mode 0600" pass
else
  check "administrator keys mode 0600" fail
fi
sudo -n -u "$ADMIN_USER" sudo -n true >/dev/null 2>&1 && check "administrator sudo path works" pass || check "administrator sudo path works" fail

UFW_TEXT=$(ufw status verbose 2>/dev/null)
grep -q '^Status: active' <<< "$UFW_TEXT" && check "UFW active" pass || check "UFW active" fail
grep -q 'deny (incoming)' <<< "$UFW_TEXT" && check "UFW default-deny incoming" pass || check "UFW default-deny incoming" fail
grep -q 'deny (routed)' <<< "$UFW_TEXT" && check "UFW default-deny routed" pass || check "UFW default-deny routed" fail
if grep -Eq '^2222/tcp[[:space:]]+ALLOW IN[[:space:]]+Anywhere' <<< "$UFW_TEXT"; then
  check "no public SSH rule" fail "2222 is open to Anywhere"
else
  check "no public SSH rule" pass
fi
grep -Eq '2222/tcp.*tailscale0.*ALLOW IN|tailscale0.*2222.*ALLOW IN' <<< "$UFW_TEXT" \
  && check "SSH allowed on Tailscale interface" pass || check "SSH allowed on Tailscale interface" fail

if command -v tailscale >/dev/null 2>&1 && [ -n "$(tailscale ip -4 2>/dev/null)" ]; then
  check "Tailscale connected" pass "ip=$(tailscale ip -4 2>/dev/null)"
else
  check "Tailscale connected" fail
fi

for svc_name in fail2ban auditd unattended-upgrades clamav-freshclam systemd-journald; do
  [ "$(systemctl is-active "$svc_name" 2>/dev/null)" = active ] \
    && check "$svc_name active" pass || check "$svc_name active" fail
done
fail2ban-client status sshd >/dev/null 2>&1 && check "fail2ban sshd jail" pass || check "fail2ban sshd jail" fail
fail2ban-client status recidive >/dev/null 2>&1 && check "fail2ban recidive jail" pass || check "fail2ban recidive jail" fail

sysctl_expect() {
  local setting_name="$1" expected="$2" actual
  actual=$(sysctl -n "$setting_name" 2>/dev/null)
  [ "$actual" = "$expected" ] && check "$setting_name=$expected" pass || check "$setting_name=$expected" fail "current=$actual"
}
sysctl_expect kernel.randomize_va_space 2
sysctl_expect kernel.dmesg_restrict 1
sysctl_expect net.ipv4.tcp_syncookies 1
sysctl_expect net.ipv4.conf.all.accept_redirects 0
sysctl_expect net.ipv4.conf.all.send_redirects 0
sysctl_expect net.ipv4.conf.all.accept_source_route 0

if [ -s /var/lib/aide/aide.db ] || [ -s /var/lib/aide/aide.db.gz ]; then
  check "active AIDE baseline exists" pass
else
  check "active AIDE baseline exists" fail "a .new database alone does not pass"
fi
[ -x /etc/cron.weekly/security-scan ] && check "weekly security scan installed" pass || check "weekly security scan installed" fail
auditctl -l 2>/dev/null | grep -q 'root_exec' && check "audit root execution rule loaded" pass || check "audit root execution rule loaded" fail
[ -d /var/log/journal ] && check "persistent journal directory" pass || check "persistent journal directory" fail

REMOTE_LOG_MATCHES=$(grep -RhsE '(^|[^#])(omfwd|@@|journal-upload)' /etc/rsyslog.conf /etc/rsyslog.d /etc/systemd 2>/dev/null | wc -l)
if [ "$REMOTE_LOG_MATCHES" -gt 0 ]; then
  check "off-host evidence configured" pass "remote log configuration"
elif find "$STATE_DIR" -maxdepth 1 -name 'last-remote-evidence-*' -mmin -1500 -print -quit 2>/dev/null | grep -q .; then
  check "off-host evidence configured" pass "fresh locked-upload marker"
else
  check "off-host evidence configured" fail "configure remote logs or locked evidence upload"
fi

ROOT_APP_UNITS=0
for unit_file in /etc/systemd/system/*.service; do
  [ -f "$unit_file" ] || continue
  unit_name=$(basename "$unit_file")
  work_dir=$(systemctl show "$unit_name" -p WorkingDirectory --value 2>/dev/null)
  exec_start=$(systemctl show "$unit_name" -p ExecStart --value 2>/dev/null)
  if [[ "$work_dir" != /opt/apps/* ]] && [[ "$exec_start" != *'/opt/apps/'* ]]; then
    continue
  fi
  run_account=$(systemctl show "$unit_name" -p User --value 2>/dev/null)
  [ -n "$run_account" ] || run_account=root
  if [ "$run_account" = root ]; then
    echo "  root application unit: $unit_name"
    ROOT_APP_UNITS=$((ROOT_APP_UNITS+1))
  fi
done
[ "$ROOT_APP_UNITS" -eq 0 ] && check "no /opt application service runs as root" pass || check "no /opt application service runs as root" fail "$ROOT_APP_UNITS unit(s)"

WORLD_SECRET_COUNT=0
if [ -d /opt/apps ]; then
  while IFS= read -r secret_file; do
    mode=$(stat -c %a "$secret_file" 2>/dev/null)
    if (( (8#$mode & 0007) != 0 || (8#$mode & 0030) != 0 )); then
      echo "  broad secret mode=$mode path=$secret_file"
      WORLD_SECRET_COUNT=$((WORLD_SECRET_COUNT+1))
    fi
  done < <(find /opt/apps -maxdepth 5 -type f \( -name '.env' -o -name '.env.*' -o -name '*credentials*.json' -o -name '*.pem' -o -name '*.key' \) ! -name '.env.example' 2>/dev/null)
fi
[ "$WORLD_SECRET_COUNT" -eq 0 ] && check "no broadly readable secret files" pass || check "no broadly readable secret files" fail "$WORLD_SECRET_COUNT file(s)"

if [ -f /root/.config/rclone/rclone.conf ]; then
  RCLONE_MODE=$(stat -c %a /root/.config/rclone/rclone.conf 2>/dev/null)
  (( (8#$RCLONE_MODE & 0077) == 0 )) && check "rclone config restricted" pass "mode=$RCLONE_MODE" || check "rclone config restricted" fail "mode=$RCLONE_MODE"
else
  check "rclone configured" fail
fi
if crontab -l 2>/dev/null | grep -qE 'backup|rclone|pg_dump|restic' || find /etc/cron.d /etc/systemd/system -maxdepth 2 -type f 2>/dev/null | grep -qiE 'backup|rclone|restic'; then
  check "automated backup schedule exists" pass
else
  check "automated backup schedule exists" fail
fi
find "$STATE_DIR" -maxdepth 1 -name 'last-offsite-backup-*' -mmin -1800 -print -quit 2>/dev/null | grep -q . \
  && check "fresh offsite backup marker" pass || check "fresh offsite backup marker" fail "older than 30h or absent"
find "$STATE_DIR" -maxdepth 1 -name 'bucket-lock-verified' -mtime -91 -print -quit 2>/dev/null | grep -q . \
  && check "bucket lock verification marker" pass || check "bucket lock verification marker" fail "verify externally at least every 90d"
find "$STATE_DIR" -maxdepth 1 -name 'last-restore-test' -mtime -91 -print -quit 2>/dev/null | grep -q . \
  && check "recent isolated restore drill" pass || check "recent isolated restore drill" fail "older than 90d or absent"

[ -f /var/run/reboot-required ] && check "no pending reboot" warn "reboot required" || check "no pending reboot" pass
PENDING_COUNT=$(apt list --upgradable 2>/dev/null | grep -vc '^Listing')
[ "$PENDING_COUNT" -eq 0 ] && check "packages up to date" pass || check "packages up to date" warn "$PENDING_COUNT pending"

echo
echo "=== summary: $PASS pass, $WARN warn, $FAIL fail ==="
[ "$FAIL" -eq 0 ]
