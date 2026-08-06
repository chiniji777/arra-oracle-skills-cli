# VPS security baseline and application release gate

Use this reference for every new application deployment, existing-VPS audit, ransomware review, and authorized non-destructive penetration test.

## Contents

1. Threat model and evidence
2. Identity and least privilege
3. Network, proxy, TLS, and database
4. Application authorization and sessions
5. Webhooks, uploads, and resource controls
6. Supply chain and deployment integrity
7. Ransomware-resistant backup
8. Detection and recovery
9. Safe penetration-test matrix
10. Rollback and release record

## 1. Threat model and evidence

Before deployment, identify:

- critical data and maximum acceptable data loss/recovery time;
- public entry points, management paths, trust boundaries, third parties, and webhook senders;
- secrets and which service/account can read each one;
- attacker outcomes: data read, data write, account takeover, remote code execution, backup deletion, log deletion, and service exhaustion.

For every gate, preserve the exact command, timestamp, exit code, and sanitized result. “Configured” is not evidence. A mutation passes only after reload/reconnect/health verification. Record exceptions with owner, reason, compensating control, and expiry date.

## 2. Identity and least privilege

Host requirements:

- Use a named key-only administrator over Tailscale. Disable direct root login after cutover.
- Inventory every authorized key by full fingerprint, owner, purpose, creation date, and expiry. Remove unowned and stale keys.
- Disable SSH password, keyboard-interactive, X11, agent forwarding, TCP forwarding, and tunnels unless a documented workflow requires one.
- Give every application its own unprivileged service account with no interactive shell and no sudo.
- Use a systemd sandbox as far as the application permits: `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict` or `full`, `ProtectHome=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, and explicit `ReadWritePaths=`.
- Set `UMask=0027` or stricter. Secret files must be 0600 or 0640 and readable only by the intended service.
- Never place credentials in source, command arguments, process titles, logs, memory files, images, or chat. Rotate a secret after any wider-than-required exposure.
- Revoke active sessions and tokens after password reset, role change, staff departure, or suspected theft.

## 3. Network, proxy, TLS, and database

Network requirements:

- Default-deny at provider and host firewalls. Publicly expose only the documented web listener; keep SSH on Tailscale unless an approved break-glass exception exists.
- Bind application, database, cache, admin panels, metrics, and debug ports to loopback or a private interface.
- Restrict outbound traffic where practical, especially SMTP, database, metadata, and management destinations.
- Confirm exposure from an independent machine; local firewall state is not an external port test.

Proxy and TLS requirements:

- Port 80 must redirect to the identical HTTPS URL and must never render or accept a login form.
- Accept TLS 1.2/1.3 only. Automate certificate renewal and alert before expiry.
- Add HSTS after every required subdomain is HTTPS-ready, plus `X-Content-Type-Options`, a deliberate referrer policy, and frame protection through CSP `frame-ancestors` or `X-Frame-Options`.
- Build a least-privilege CSP for the application. Remove framework/version headers and disable production source maps unless protected.
- Bound request body, upload, header, and timeout sizes. Rate-limit expensive and unauthenticated routes at the edge and application.
- Overwrite forwarding headers at the trusted proxy; never trust the first client-supplied `X-Forwarded-For` value.

Database requirements:

- Listen on loopback/private interfaces only; require strong per-service credentials and modern password authentication/TLS where TCP is used.
- Give the application only its database/schema permissions; backup and migration identities are separate.
- Do not expose database backups or admin tools under the web root.
- Encrypt sensitive fields when the threat model requires protection from database-only disclosure; keep keys outside the database.

## 4. Application authorization and sessions

Create a route matrix with method, route, authentication, allowed roles, object ownership rule, rate limit, side effects, and returned sensitive fields.

Required rules:

- Default-deny every route; maintain a small explicit public allowlist.
- Check object-level authorization server-side whenever a client supplies an ID, filename, external ID, account, page, tenant, or conversation reference. Random IDs reduce guessing but never replace authorization.
- Make GET/HEAD side-effect-free. Use an authenticated, authorized write method for every state transition.
- Return only necessary fields. Avoid existence differences that enable enumeration.
- Protect public capability URLs with at least 128 bits of randomness, narrow scope, short expiry, and revocation.
- Enforce role and ownership again inside server actions/background jobs; proxy or UI checks are not security boundaries.
- Use Argon2id or a current equivalent for passwords. Require MFA for privileged administration where available.
- Use Secure, HttpOnly, SameSite cookies with bounded expiry. Rotate session identifiers after login/privilege change and store revocable server-side state.
- Validate SSO signature, issuer/audience where applicable, issued-at, expiry, and revocation. Shared secrets need rotation.
- Use CSRF tokens or strict origin checks for cookie-authenticated state changes. SameSite alone is not a complete CSRF design.
- Apply durable limits by account plus trusted network identity. Limits must survive restart and coordinate across instances.
- Log authentication, authorization denials, role changes, exports, sensitive reads, and rate-limit events without secret or message content.

## 5. Webhooks, uploads, and resource controls

Webhooks:

- Verify signatures against raw bytes before parsing or side effects; compare in constant time.
- Reject stale/replayed events using timestamp/nonce or provider event ID, and make processing idempotent.
- Limit body size and request rate before expensive work. Keep provider verification secrets distinct per environment.
- Test invalid, missing, replayed, and oversized signatures without using customer events.

Uploads and media:

- Enforce size, count, content signature, allowed type, randomized server filename, and path containment.
- Store uploads outside executable/web roots and serve through authorization or short-lived signed links.
- Reject `..`, separators, alternate encodings, double extensions, and active content that the application cannot safely render.
- Scan untrusted files when useful, but do not treat antivirus as authorization or sandboxing.

Resource controls:

- Bound pagination, exports, image transforms, search, report generation, chat creation, and polling frequency.
- Add queue concurrency, timeouts, circuit breakers, and memory/CPU limits for expensive work.
- Do not let unauthenticated reads trigger writes, jobs, outbound messages, or billing.

## 6. Supply chain and deployment integrity

- Deploy a reviewed commit from a clean worktree and committed lockfile. Record both hashes.
- Install with the ecosystem’s frozen-lockfile and production-only mode. Do not compile or run from an unexplained drifted dependency tree.
- Scan direct and transitive production dependencies. Block applicable critical/high findings; document why a finding is not reachable before accepting it.
- Use supported runtime/framework versions and subscribe to security advisories.
- Run secret scanning before commit and before packaging. Exclude `.env`, backups, dumps, keys, uploads, VCS metadata, test credentials, and local caches from artifacts.
- Use separate build and runtime identities/images where practical. Production must not need compilers or development tools.
- Verify deployed source, lockfile, and unit hashes against the approved release.

## 7. Ransomware-resistant backup

A backup passes only when all are true:

- It is off-host and encrypted in transit/at rest.
- Every snapshot uses a unique object key; production never mirrors deletion to the backup.
- A bucket lock/immutable retention rule prevents overwrite and deletion for the recovery window.
- The VPS holds only an object-scoped data token; the token that changes lock/lifecycle/bucket configuration stays elsewhere.
- Backup failure alerts leave the VPS through a separate channel.
- At least one additional provider/offline layer exists for critical systems.
- A real isolated restore validates schema, row/content expectations, uploads, and application startup—not merely archive listing.
- Restore drills occur at least quarterly and after schema/storage redesign. Record date, duration, source snapshot, and result.

Do not run `rclone sync` to the protected prefix and do not let the on-host credential delete remote history. Retention cleanup belongs in provider lifecycle rules and cannot override the longer bucket lock.

## 8. Detection and recovery

- Keep auditd rules for identity files, SSH, sudo, cron, systemd, application units, backup scripts, and root execution.
- Initialize and promote the AIDE baseline only from a trusted clean state. Alert on changes; do not auto-accept them.
- Keep journald persistent and bounded; forward auth/audit/firewall/application security events off-host.
- Alert on new listeners, new root keys/accounts, sudo changes, service-unit changes, failed backups, stale restore marker, security scanner findings, unusual exports, repeated authorization denials, and certificate expiry.
- Maintain a rebuild path: provider access, infrastructure/config in version control, dependency locks, database/upload restore steps, DNS/tunnel inventory, and secret-rotation checklist.
- For suspected compromise, preserve evidence, isolate access, rotate from a clean workstation, rebuild from trusted images, and restore known-good data. Do not “clean and keep” a root-compromised host as the primary plan.

## 9. Safe penetration-test matrix

Use synthetic records and unique markers. Capture before/after database counts around every write probe.

Required non-destructive checks:

- External port discovery against the approved port list.
- HTTP-to-HTTPS redirect, TLS policy, certificate chain/renewal, and response headers.
- Common sensitive paths: environment files, VCS metadata, backups, package metadata, debug/status pages, source maps, and traversal encodings.
- Authentication absence/invalidity/expiry; role boundary; account disablement; session revocation after password change.
- Object-ID substitution between two synthetic accounts/tenants and a nonexistent ID; compare status and returned fields.
- GET/HEAD side effects through database/event counts.
- Login and public-route rate limits with a small bounded request count; forwarding-header spoof resistance; restart persistence in staging.
- CSRF/origin rejection, CORS non-reflection, TRACE rejection, webhook invalid/replay signatures, upload type/path/size rejection.
- Dependency and secret scan of the exact deployed artifact.

Stop immediately if a probe exposes real customer content, triggers a third-party message/payment/order, affects availability, reaches legal/identity confirmation, or crosses the authorized target. Preserve the minimum sanitized evidence and escalate.

## 10. Rollback and release record

Every release record must contain:

- approved target/scope and maintenance window;
- previous and new commit/lockfile/unit/proxy hashes;
- snapshot and backup object used for rollback;
- SSH/firewall recovery commands and tested provider-console path;
- database migration down/forward-recovery plan;
- health, security, backup, restore, and synthetic end-to-end results;
- remaining warnings/exceptions with owner and expiry;
- timestamped confirmation that no customer data or unintended external mutation occurred during testing.

Primary references:

- CISA StopRansomware Guide: <https://www.cisa.gov/stopransomware/ransomware-guide>
- Cloudflare R2 bucket locks: <https://developers.cloudflare.com/r2/buckets/bucket-locks/>
- OWASP object-level authorization testing: <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization>
