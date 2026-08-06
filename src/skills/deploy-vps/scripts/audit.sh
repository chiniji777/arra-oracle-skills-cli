#!/usr/bin/env bash
# Read-only VPS security and exposure inventory.
# Usage: ssh <vps> 'bash -s' < audit.sh
# shellcheck disable=SC1091
set +e

H() { echo; echo "### $* ###"; }

H "IDENTITY AND RESOURCES"
hostname
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"
echo "kernel=$(uname -r)"
echo "uptime=$(uptime -p 2>/dev/null)"
df -h / 2>/dev/null | tail -1
free -h 2>/dev/null | head -2
[ -f /var/run/reboot-required ] && echo "REBOOT_REQUIRED=yes" || echo "REBOOT_REQUIRED=no"

H "UPDATES"
UPGRADE_COUNT=$(apt list --upgradable 2>/dev/null | grep -vc '^Listing')
echo "upgradable_packages=$UPGRADE_COUNT"
apt list --upgradable 2>/dev/null | grep -v '^Listing' | head -12

H "EFFECTIVE SSH POLICY"
sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|maxauthtries|allowusers|allowgroups|x11forwarding|allowtcpforwarding|allowagentforwarding|permittunnel) '
for key_file in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$key_file" ] || continue
  echo "$key_file keys=$(grep -cvE '^($|#)' "$key_file") mode=$(stat -c %a "$key_file" 2>/dev/null) owner=$(stat -c %U:%G "$key_file" 2>/dev/null)"
done

H "FIREWALL AND LISTENERS"
if command -v ufw >/dev/null 2>&1; then
  ufw status verbose 2>/dev/null | head -30
else
  echo "UFW=NOT_INSTALLED"
fi
echo "iptables_input=$(iptables -S INPUT 2>/dev/null | head -1)"
ss -H -tulpn 2>/dev/null | awk '{print $1, $5, $7}' | head -40
echo "External exposure must be tested from a separate machine and provider firewall."

H "SECURITY SERVICES"
for svc_name in fail2ban auditd unattended-upgrades clamav-freshclam tailscaled cloudflared rsyslog systemd-journald; do
  printf '%-24s active=%-12s enabled=%s\n' "$svc_name" \
    "$(systemctl is-active "$svc_name" 2>/dev/null || true)" \
    "$(systemctl is-enabled "$svc_name" 2>/dev/null || true)"
done
fail2ban-client status sshd 2>/dev/null | grep -E 'Currently|Total|Banned IP list' | sed 's/Banned IP list:.*/Banned IP list: [redacted]/'

H "KERNEL BASELINE"
for setting_name in \
  kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope \
  kernel.unprivileged_bpf_disabled fs.protected_hardlinks fs.protected_symlinks \
  net.ipv4.tcp_syncookies net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects \
  net.ipv4.conf.all.accept_source_route net.ipv4.conf.all.rp_filter; do
  printf '%-48s %s\n' "$setting_name" "$(sysctl -n "$setting_name" 2>/dev/null)"
done
findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS / 2>/dev/null
findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS /tmp 2>/dev/null
findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS /dev/shm 2>/dev/null

H "CUSTOM SERVICES AND PRIVILEGE"
for unit_file in /etc/systemd/system/*.service; do
  [ -f "$unit_file" ] || continue
  unit_name=$(basename "$unit_file")
  active_state=$(systemctl is-active "$unit_name" 2>/dev/null)
  run_account=$(systemctl show "$unit_name" -p User --value 2>/dev/null)
  [ -n "$run_account" ] || run_account=root
  no_new_privs=$(systemctl show "$unit_name" -p NoNewPrivileges --value 2>/dev/null)
  protect_system=$(systemctl show "$unit_name" -p ProtectSystem --value 2>/dev/null)
  private_tmp=$(systemctl show "$unit_name" -p PrivateTmp --value 2>/dev/null)
  printf '%s active=%s account=%s NoNewPrivileges=%s ProtectSystem=%s PrivateTmp=%s\n' \
    "$unit_name" "$active_state" "$run_account" "$no_new_privs" "$protect_system" "$private_tmp"
done

H "SECRET FILE METADATA"
if [ -d /opt/apps ]; then
  find /opt/apps -maxdepth 5 -type f \
    \( -name '.env' -o -name '.env.*' -o -name '*credentials*.json' -o -name '*.pem' -o -name '*.key' \) \
    -printf '%m %u:%g %p\n' 2>/dev/null | sort | head -80
else
  echo "no /opt/apps"
fi
echo "Values were not read. Modes with group/other access require review."

H "DATABASE BINDINGS"
ss -H -ltnp 2>/dev/null | grep -E ':(5432|3306|6379|27017|9200)( |$)' || echo "no common database listener found"
if command -v psql >/dev/null 2>&1 && id postgres >/dev/null 2>&1; then
  sudo -u postgres psql -tAc 'SHOW listen_addresses; SHOW password_encryption; SHOW ssl;' 2>/dev/null
fi

H "PROXY AND TLS DECLARATIONS"
if command -v nginx >/dev/null 2>&1; then
  nginx -T 2>/dev/null | grep -E 'listen .*80|listen .*443|ssl_protocols|server_tokens|Strict-Transport-Security|Content-Security-Policy|X-Content-Type-Options|X-Frame-Options|Referrer-Policy|client_max_body_size' | head -80
else
  echo "nginx not installed"
fi

H "INTEGRITY AND EVIDENCE"
for aide_db in /var/lib/aide/aide.db /var/lib/aide/aide.db.gz /var/lib/aide/aide.db.new /var/lib/aide/aide.db.new.gz; do
  [ -e "$aide_db" ] && stat -c '%n mode=%a owner=%U:%G modified=%y size=%s' "$aide_db"
done
[ -d /var/log/journal ] && echo "persistent_journal=yes" || echo "persistent_journal=no"
REMOTE_LOG_MATCHES=$(grep -RhsE '(^|[^#])(omfwd|@@|journal-upload)' /etc/rsyslog.conf /etc/rsyslog.d /etc/systemd 2>/dev/null | wc -l)
echo "remote_log_config_matches=$REMOTE_LOG_MATCHES"
echo "journal_disk_usage=$(journalctl --disk-usage 2>/dev/null | tail -1)"

H "BACKUP AND RESTORE EVIDENCE"
crontab -l 2>/dev/null | grep -iE 'backup|rclone|pg_dump|restic' | head -10
find /etc/cron.d /etc/cron.daily /etc/systemd/system -maxdepth 2 -type f 2>/dev/null | grep -iE 'backup|restic|rclone' | head -20
if [ -f /root/.config/rclone/rclone.conf ]; then
  stat -c 'rclone_config mode=%a owner=%U:%G' /root/.config/rclone/rclone.conf
else
  echo "rclone_config=missing"
fi
echo "root_filesystem=$(findmnt -no SOURCE / 2>/dev/null)"
echo "backup_filesystem=$(findmnt -T /var/backups -no SOURCE 2>/dev/null)"
find /var/backups -type f -printf '%T@ %TY-%Tm-%TdT%TH:%TM:%TS %s %p\n' 2>/dev/null | sort -nr | head -10 | cut -d' ' -f2-
if [ -f /var/lib/vps-security/last-restore-test ]; then
  echo -n "last_restore_test="; head -1 /var/lib/vps-security/last-restore-test
else
  echo "last_restore_test=missing"
fi
echo "Provider backup, bucket lock, retention, and external restore must be verified outside this host."

H "RECENT ACCESS AND FAILURES"
last -n 8 -F 2>/dev/null | sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/[redacted-ip]/g' | head -8
systemctl --failed --no-legend 2>/dev/null | head -20

H "APPLICATION MANUAL GATES"
echo "Run verify-app.sh with SERVICE_UNIT, SERVICE_DIR, APP_PORT, and PUBLIC_URL."
echo "Review route authorization, GET side effects, sessions, durable limits, webhooks, uploads, dependency lock, and synthetic ID-substitution tests."

H "DONE — READ-ONLY AUDIT"
