# Fleet security lessons

## Contents

1. Repository inventory
2. Secrets
3. Authorization and sessions
4. Deployment and runtime
5. Backup and recovery
6. Cloud and network
7. Detection and verification
8. Source map

## 1. Repository inventory

The initial skill research discovered 160 local checkout paths, 116 unique Git common directories, and 95 unique histories owned by the primary ecosystem organizations. Worktrees often share history but may carry different revisions, security scripts, hooks, or uncommitted state.

Regression rule: report checkout, history, revision, and dirty-worktree counts separately. Deduplicate identical clean revisions, not entire repositories.

Measured failure: a secret gate existed on one worktree branch while the main branch lacked the tracked scanner. The shared hook failed open because its target script was absent. A green hook in one worktree did not prove coverage elsewhere.

## 2. Secrets

A fleet audit found a live ecosystem API credential committed to a public repository for months. Hand-written regexes missed it because the prefix was specific to the ecosystem; Gitleaks with custom rules found it.

Regression rules:

- scan full Git history during baseline/deep mode and changed/untracked material daily;
- extend vendor rules for measured local credential formats;
- never expose matched values in output;
- verify public/private visibility independently;
- treat repository privatization as containment, not rotation;
- revoke/rotate, migrate consumers, verify the old value fails, then remove compatibility;
- check every active branch for the gate, not only one worktree;
- do not broadly allowlist tests or fixtures because real credentials are often copied there.

Source patterns: `iris-oracle` Gitleaks gate and `project_committed_credentials_audit.md`; `maw-js` mode-0600 generated secrets and constant-time comparisons.

## 3. Authorization and sessions

A production ERP exposed a sequential numeric conversation endpoint without authentication. Anonymous GET returned message records and also advanced business state; POST accepted writes; public image names extended exposure. UUIDs elsewhere did not protect the numeric route.

Regression rules:

- inventory every public route explicitly and default-deny the rest;
- authorize the object, not only the endpoint or role;
- test two synthetic identities/tenants plus nonexistent objects;
- require GET/HEAD to be side-effect-free;
- bind media access to authorization or short-lived narrow capabilities;
- use durable account-plus-trusted-network limits;
- overwrite forwarding headers at the trusted proxy;
- bound sessions and revoke after password/role/account changes;
- validate SSO issue time, expiry, audience/issuer, and revocation;
- sign webhook raw bytes, reject replay, and make processing idempotent;
- keep bearer/session material out of query strings and logs.

Working patterns were found in `manage-nhealth-erp` persistent database-backed credential limits, `GrowyFood` signed/expiring OAuth state and role guards, `channel-hub` security-header and permission tests, and `maw-js` timing-safe comparison tests.

## 4. Deployment and runtime

Measured incidents included production environment files overwritten by broad rsync, services running as root with world-readable secrets, drifted lockfiles, development dependencies installed in production, and a systemd service that had some sandbox flags but still declared `User=root`.

Regression rules:

- bake secret/state exclusions into deploy wrappers, especially with `--delete`;
- hash protected environment files before and after deploy without reading values;
- deploy a clean reviewed revision with a committed lockfile;
- record deployed revision, lockfile, unit, and proxy hashes;
- run every service under a dedicated non-root account;
- require explicit writable paths and systemd sandboxing;
- keep databases and application listeners on loopback/private interfaces;
- do not infer key ownership from comments; verify full fingerprints;
- verify credentials through the real endpoint, not a self-roundtrip using the same possibly stripped variable;
- ensure runtime markers and immutable release archives identify non-Git deployments.

Source patterns: `manage-nhealth-erp` service units and secret-proof tests, `thinkfirst-erp` deploy guards, `pdc-sit-progress` systemd timers, and the rsync/sudo/key-identity memory regressions.

## 5. Backup and recovery

Measured failures included months with no backup, database-only backup that omitted uploads, same-disk backup on the production host, local retention mistaken for ransomware protection, and records whose files disappeared during redeploy.

Another implementation recorded `last_restore_test_at` after only `gunzip -t` and `pg_restore --list`. Those checks prove readability/structure, not restoration.

Regression rules:

- enumerate database, uploads, attachments, object storage, configuration, and release artifacts separately;
- require off-host encrypted unique snapshots and immutable retention;
- never mirror production deletion into protected backup history;
- keep lock/lifecycle credentials away from production;
- make missing destination or remote verification fail closed;
- schedule dumps before the outer restic snapshot and ensure excludes do not swallow them;
- avoid pre-compressing restic inputs when it destroys deduplication;
- alert through a channel independent of the host;
- restore into isolation and validate schema, content expectations, uploads, and application startup;
- measure duration against RTO and record snapshot identity against RPO;
- treat provider snapshots as a second layer, not the only layer.

Working patterns: `pdc-sit-progress` archives with manifests/checksums and integration tests; `nbs-central` offsite custody plus alerts (but its structure check must not be labeled a restore); `deploy-vps` unique R2 objects with bucket locks and isolated restore markers.

## 6. Cloud and network

Working hosts used Tailscale-only administration, host default-deny firewall, Cloudflare Tunnel to loopback Nginx, database loopback binding, bucket-scoped R2 tokens, and `no_check_bucket` for narrowly scoped R2 access.

Measured failures included public root SSH, no provider firewall, broad outbound access, same-domain HTTP login that did not redirect to HTTPS, absent HSTS/security headers, and tunnel outages caused by DNS ownership drift after reboot.

Regression rules:

- audit provider and host firewall independently from an external machine;
- require named administration and fingerprint inventory;
- keep application/database/admin/metrics listeners private;
- dedicate port 80 to an identical HTTPS redirect;
- review Cloudflare DNS/tunnel ownership and boot-time health;
- inventory cloud principals, inactive keys, MFA, broad roles, public buckets, locks, deletion protection, audit logs, budgets, and drift;
- keep provider configuration credentials separate from data-plane credentials.

## 7. Detection and verification

Fleet audits repeatedly found controls installed but inactive, stale integrity baselines, local-only evidence, pending reboots, failed services, and backup jobs with no restore sensor.

Regression rules:

- record effective state, not package presence;
- alert on new listeners, root keys/accounts, sudo/unit changes, failed services, stale backup/restore, certificate expiry, disk pressure, and authorization denials;
- keep remote append-resistant evidence so root compromise cannot erase the only trail;
- compare AIDE against a known-clean promoted baseline and never auto-accept changes;
- use deterministic `scripts/verify/<service>.sh` health, smoke, and prior-incident regressions;
- close findings only when the original failing sensor passes.

## 8. Source map

Repositories deeply sampled during creation:

- `manage-nhealth-erp`: persistent auth limits, permission tests, secret-proof tests, service units, proxy/security headers;
- `Frozen_ERP`: tracked database backups, security headers, auth/rate limits, deployment and regression gates;
- `VIP-Garage`: photo backup, passkeys, permissions, middleware;
- `thinkfirst-erp`: security documentation, RBAC matrix, deployment guard, backup, audit middleware;
- `GrowyFood`: role guards, audit guardrails, signed OAuth state, marketplace webhooks, backup tests;
- `marketty`: security workflow, Dependabot, middleware, containers, Nginx;
- `pasutara-erp`: production incident route/auth/session/rate-limit/backup evidence;
- `pdc-sit-progress`: backup manifests, restore checks, timers, auth and file controls;
- `nbs-central`: backup custody, alerts, service units, audit middleware;
- `channel-hub`: TOTP, durable limits, headers, permissions and webhook ingestion;
- `math-draft`: backup/deploy scripts, R2 operations, webhook and middleware;
- `maw-js`: security policy, CodeQL/Dependabot, token/auth tests, filesystem race reviews;
- `arra-oracle-skills-cli/deploy-vps`: current host, application, immutable backup, restore, and safe-test baseline.

All discovered local Git histories were inventoried; only the repositories with reusable security controls or measured failures were deeply sampled. Third-party repositories remain dependency inputs and should be evaluated with provenance/advisory tooling rather than copied as internal policy.
