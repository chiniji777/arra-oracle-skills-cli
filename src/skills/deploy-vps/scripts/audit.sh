#!/usr/bin/env bash
# Read-only VPS security + infra audit
# Usage: ssh <vps> "bash -s" < audit.sh
set +e

H() { echo; echo "### $* ###"; }

H "IDENTITY"
hostname
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"
echo "kernel: $(uname -r)"
echo "uptime: $(uptime | sed 's/^.*up //; s/, *[0-9]* user.*//')"
[ -f /var/run/reboot-required ] && echo "REBOOT_REQUIRED=yes" || echo "REBOOT_REQUIRED=no"

H "PUBLIC IPS"
hostname -I 2>/dev/null
ip -4 addr 2>/dev/null | grep "inet " | grep -v "127.0\|tailscale\|docker\|172.17\|10.0.0.\|10.96\|10.244" | head -3 | awk '{print $2}'

H "RESOURCES"
df -h / 2>/dev/null | tail -1
free -h 2>/dev/null | head -2
nproc 2>/dev/null

H "UPDATES"
APT=$(apt list --upgradable 2>/dev/null | grep -v Listing | wc -l)
echo "upgradable_packages: $APT"
apt list --upgradable 2>/dev/null | grep -v Listing | head -8

H "SSH_HARDENING"
grep -E "^Port|^PermitRoot|^Password|^MaxAuth|^AllowUsers" /etc/ssh/sshd_config 2>/dev/null

H "FIREWALL"
if which ufw >/dev/null 2>&1; then
  ufw status 2>/dev/null | head -10
else
  echo "UFW: NOT_INSTALLED"
fi
echo "---iptables INPUT policy---"
iptables -L INPUT -n 2>/dev/null | head -3

H "SECURITY_SERVICES"
for s in fail2ban auditd unattended-upgrades clamav-freshclam tailscaled cloudflared; do
  printf "%-22s %s\n" "$s" "$(systemctl is-active $s 2>/dev/null || echo not-installed)"
done

H "FAIL2BAN_STATS"
fail2ban-client status sshd 2>/dev/null | grep -E "Banned|Total" | head -5

H "TAILSCALE"
if which tailscale >/dev/null 2>&1; then
  tailscale status 2>/dev/null | head -2
else
  echo "NOT_INSTALLED"
fi

H "LISTENING_PORTS"
ss -tlnp 2>/dev/null | grep LISTEN | awk '{printf "%-25s %s\n", $4, $6}' | head -20

H "PM2_SERVICES"
if which pm2 >/dev/null 2>&1; then
  pm2 jlist 2>/dev/null | python3 -c "import sys,json; [print(f\"  {x['name']:30s} {x['pm2_env']['status']:10s} restarts={x['pm2_env']['restart_time']}\") for x in json.loads(sys.stdin.read())]" 2>/dev/null || pm2 list 2>/dev/null | head -20
else
  echo "no_pm2"
fi

H "DOCKER_CONTAINERS"
if which docker >/dev/null 2>&1; then
  docker ps --format "  {{.Names}}\t{{.Status}}\t{{.Image}}" 2>/dev/null | head -10
else
  echo "no_docker"
fi

H "DATABASES"
[ -d /var/lib/postgresql ] && echo "postgres: $(du -sh /var/lib/postgresql 2>/dev/null | awk '{print $1}')"
[ -d /var/lib/mysql ] && echo "mysql: $(du -sh /var/lib/mysql 2>/dev/null | awk '{print $1}')"
sudo -u postgres psql -tAc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname<>'postgres'" 2>/dev/null | sed 's/^/  pg_db: /'

H "BACKUP_STATUS"
crontab -l 2>/dev/null | grep -iE "backup|rclone|pg_dump|s3" | head -5
ls /etc/cron.daily/ /etc/cron.weekly/ /etc/cron.d/ 2>/dev/null | grep -iE "backup|security" | head -5
echo "---rclone configured?---"
test -f /root/.config/rclone/rclone.conf && echo yes || echo no

H "FAILED_SERVICES"
systemctl --failed --no-legend 2>/dev/null | head -5

H "APPS_IN_OPT"
for d in /opt/apps/* /opt/[a-z]*; do
  [ -d "$d" ] && echo "  $d ($(du -sh $d 2>/dev/null | awk '{print $1}'))"
done | head -15

H "RECENT_LOGINS"
last -n 5 -F 2>/dev/null | head -5

H "DONE"
