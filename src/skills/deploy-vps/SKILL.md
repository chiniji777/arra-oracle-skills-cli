---
name: deploy-vps
description: Provision, harden, audit, and release a Linux VPS with private administration, least-privilege services, locked-down secrets and databases, HTTPS, application authorization checks, durable rate limits, supply-chain checks, remote detection, and immutable offsite backups with a restore drill. Use when creating a VPS, onboarding or auditing an existing server, deploying a service, reviewing ransomware resilience, or running an authorized non-destructive security test.
---

# deploy-vps — secure VPS provisioning and release gates

> **Hard rule from พี่นัท**: do not expose an application until the host, backup, and application gates all pass. A local backup, a root-run service, or “the firewall is active” is not enough.

## Safety contract

- Write a preflight record before changing SSH, firewall, storage, DNS, or service units: current state, exact verification command, rollback command, and an open recovery session.
- Keep one tested SSH session open until a second session succeeds through the final management path.
- Never run brute force, destructive payloads, customer-data extraction, malware, denial-of-service load, or persistence tests without explicit authorization for that exact action.
- Audit existing production systems read-only first. Verify state after every mutation; never retry a possibly successful action blindly.
- Do not print or copy secret values. Record paths, ownership, mode, and rotation state only.

## Phase order

| # | Phase | Completion sensor |
|---|---|---|
| 0 | Preflight and recovery | provider console/snapshot available, second SSH shell open, state captured |
| 1 | Host hardening | `harden.sh` completes and SSH reconnects |
| 2 | Private management plane | Tailscale works and public SSH rule is removed |
| 3 | Monitoring and evidence | named admin/monitor access works, persistent and remote evidence configured |
| 4 | Immutable offsite backup | unique snapshots upload, bucket lock exists, isolated restore succeeds |
| 5 | Application security gate | service, secrets, proxy, auth matrix, dependencies, and safe probes pass |
| 6 | Final deterministic verify | `verify.sh` and, when an app exists, `verify-app.sh` exit 0 |
| 7 | Inventory and notification | evidence paths, exceptions, restore date, and owner are recorded |

No “done” report is allowed before Phases 0–6 pass or an explicit risk exception names an owner and expiry date.

## Phase 0 — Preflight and recovery

Before changing the VPS:

1. Confirm provider console access and create a provider snapshot when the operation is not trivially reversible.
2. Record `ss -tulpn`, `ufw status verbose`, `sshd -T`, `systemctl --failed`, disk usage, mounted filesystems, current admin keys count, and active application units.
3. Open a second SSH shell and keep the first shell untouched as the recovery path.
4. Confirm the intended public services and deny every other inbound port at both provider firewall and host firewall where supported.
5. Decide the rollback for SSH, UFW, Tailscale, Nginx, database, and every service unit before editing them.

If the image arrived with an empty `INPUT DROP` policy and SSH is unreachable, use the provider console to restore only loopback, established traffic, and the current SSH port temporarily. Do not flush an existing production firewall.

## Phase 1 — Host hardening

Copy `scripts/harden.sh` to the VPS and run it as root. It creates a named `ops` administrator by copying the already-authorized bootstrap keys; override with `ADMIN_USER=<name>`.

```bash
ADMIN_USER=ops bash /root/harden.sh
```

The script must leave these controls in place:

- SSH key-only on 2222, forwarding disabled, low retry count, and temporary root key access only until Phase 2 succeeds.
- UFW default-deny inbound/routed, with public SSH allowed only during the cutover.
- fail2ban sshd + recidive, unattended security updates, auditd, AIDE, rkhunter, ClamAV, hardened sysctls, persistent journal, and loopback-only Postfix.
- A named administrator with auditable sudo access; applications must never run as this account or root.

Immediately test from another shell:

```bash
ssh -p 2222 ops@<PUBLIC_IP>
sudo -n true
```

If either command fails, keep the original session open and restore the SSH drop-in from its `.pre-iris` backup before reloading SSH.

## Phase 2 — Private management plane

Install Tailscale and test SSH over the private address before closing public SSH:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
tailscale up
ufw allow in on tailscale0 to any port 2222 proto tcp comment 'SSH via Tailscale'
tailscale ip -4
```

From a separate workstation shell:

```bash
ssh -p 2222 ops@<TAILSCALE_IP>
```

Only after that succeeds:

```bash
ufw --force delete allow 2222/tcp
sed -i 's/^PermitRootLogin .*/PermitRootLogin no/; s/^AllowUsers .*/AllowUsers ops/' /etc/ssh/sshd_config.d/99-iris-hardening.conf
sshd -t && systemctl reload ssh
```

Replace `ops` with the selected admin name. Verify the private session again. A public SSH exception needs a documented reason, source-IP restriction at both firewalls, owner, and expiry date.

For public web services, prefer a Cloudflare tunnel to a loopback application port. If direct 80/443 is required, expose only Nginx/Caddy; never expose the application or database listener directly.

## Phase 3 — Monitoring and evidence

- Add Ira’s monitoring key to the named admin account, not root. Validate the complete fingerprint against the trusted inventory; a key comment is not identity proof.
- Keep journald persistent with bounded disk use. Forward auth, audit, firewall, backup, and application security events to a separate system or upload them frequently to a locked backup prefix.
- Alert on failed services, disk pressure, pending reboot, repeated bans, backup failure, stale restore drill, AIDE changes, malware/rootkit findings, and certificate expiry.
- Never whitelist a broad third-party network in fail2ban. Add only an explicitly verified management source when public SSH has an approved exception.

## Phase 4 — Immutable offsite backup

Read the ransomware section in `references/security-baseline.md` before configuring backup.

1. Create a dedicated R2 bucket and a bucket-scoped object token. Keep the token that can change bucket configuration off the VPS.
2. Add an R2 bucket-lock rule before the first production backup. Use at least 30 days for normal systems and a longer period where recovery requirements demand it.
3. Store unique timestamped objects. Never use `rclone sync`, overwrite a daily key, or run remote deletion from the production VPS.
4. Run the appropriate backup template. Missing R2 configuration or failed remote verification must make the job fail.
5. Restore the database and files into an isolated location, validate application-level data, and record the date in `/var/lib/vps-security/last-restore-test`.
6. Add a provider snapshot/backup as a second layer when available; it does not replace the locked offsite copy.

Example lock command from a trusted workstation, never with a bucket-management token stored on the VPS:

```bash
npx wrangler r2 bucket lock add <bucket> production-retention --retention-days 30
```

Verify the rule is listed and confirm a disposable uploaded object cannot be overwritten or deleted while locked.

After the external lock check and isolated restore succeed, create sanitized verification markers on the VPS:

```bash
install -d -m 0700 /var/lib/vps-security
date -Iseconds > /var/lib/vps-security/bucket-lock-verified
date -Iseconds > /var/lib/vps-security/last-restore-test
chmod 0600 /var/lib/vps-security/bucket-lock-verified /var/lib/vps-security/last-restore-test
```

## Phase 5 — Application security release gate

Read `references/security-baseline.md` completely whenever installing, exposing, or auditing an application. It defines the mandatory threat model and pass/fail evidence.

At minimum:

- Run the service as a dedicated unprivileged account with a hardened systemd unit and explicit writable paths.
- Keep secret files at 0600/0640 outside the web root; rotate any secret that was world-readable or committed.
- Bind the application and database to loopback/private interfaces only. Enforce HTTPS redirect, modern TLS, security headers, body limits, and trusted proxy handling.
- Default-deny routes. Inventory every public route, verify object-level authorization for every client-supplied ID, keep GET side-effect-free, and protect uploads/images.
- Use durable account + network rate limits, bounded sessions, revocation on password/role changes, signed/replay-resistant webhooks, and CSRF protection where applicable.
- Deploy from a clean committed lockfile, production-only dependencies, supported patched versions, and a passing high-severity dependency scan.
- Run non-destructive external probes for ports, HTTP redirect, headers, sensitive files, source maps, CORS, TRACE, unauthenticated access, object-ID substitution, and invalid webhook signatures. Use synthetic records only.

Then run:

```bash
SERVICE_UNIT=<unit> SERVICE_DIR=<dir> APP_PORT=<port> PUBLIC_URL=https://<host> \
  bash scripts/verify-app.sh
```

The script covers runtime controls. Manual authorization/threat-model evidence remains mandatory because host scanners cannot prove business authorization.

## Phase 6 — Final deterministic verification

Run on the VPS:

```bash
bash scripts/verify.sh
bash scripts/audit.sh > /var/log/vps-security-audit-$(date +%F).log
```

`verify.sh` must exit 0. Warnings need a named, dated exception; failures block deployment. From a separate machine, confirm only approved ports respond—local `ss` and UFW output cannot prove the provider edge is closed.

For an application, run `verify-app.sh` again after deployment and after every proxy, auth, dependency, database, or service-unit change. Add service-specific health, smoke, and regression sensors under the application repo’s `scripts/verify/` directory.

## Phase 7 — Inventory and notification

Record without secrets:

- provider/region, public and Tailscale addresses, approved public ports, admin and service-account names;
- firewall owner, certificate renewal sensor, log destination, backup bucket/prefix, lock duration, last successful backup, and last restore drill;
- deployed commit/lockfile hash, dependency scan date, application verification evidence, exceptions, owners, and expiry dates.

Update `reference_vps_inventory.md`, notify Ira, and report completion to พี่นัท only after command output proves the gates passed.

## Auditing an existing VPS

Start read-only:

```bash
ssh <vps> 'bash -s' < scripts/audit.sh
```

Compare the output with `references/security-baseline.md`. Do not apply `harden.sh` blindly to production: plan each mutation, rollback, maintenance window, and session-preservation step. Safe penetration testing requires explicit authorization and synthetic data.

## Files in this skill

| File | Purpose |
|---|---|
| `SKILL.md` | ordered provisioning and release gates |
| `references/security-baseline.md` | full host, application, backup, and safe-test requirements |
| `scripts/harden.sh` | idempotent new-host baseline |
| `scripts/audit.sh` | read-only host and exposure inventory |
| `scripts/verify.sh` | deterministic host/backup gate |
| `scripts/verify-app.sh` | deterministic application runtime gate |
| `scripts/backup-postgres.sh` | unique PostgreSQL snapshot to locked R2 |
| `scripts/backup-sqlite.sh` | unique SQLite snapshot to locked R2 |
| `scripts/backup-files.sh` | unique file archive to locked R2 |

## Related memory

- `project_pasutara_security_audit_2026_08_07.md` — failure modes that expanded this gate
- `reference_vps_hardening_checklist.md` — fleet hardening reference
- `feedback_vps_deploy_backup_mandatory.md` — backup-before-done rule
- `feedback_vps_provision_must_harden.md` — harden-first rule
- `feedback_rclone_s3_no_check_bucket.md` — R2 client requirement
- `reference_ira_vps_deployment_pattern.md` — service deployment pattern after all gates pass
- `reference_vps_inventory.md` — managed VPS inventory
