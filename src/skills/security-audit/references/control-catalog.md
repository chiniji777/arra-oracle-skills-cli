# Security control catalog

## Contents

1. Evidence and governance
2. Repository hygiene
3. CI/CD and supply chain
4. ERP and application security
5. VPS and runtime
6. Cloud and IAM
7. Backup and ransomware resilience
8. Detection and response
9. Safe test matrix
10. Finding closure

## 1. Evidence and governance

### Asset and risk inventory

- Inventory source repositories, worktrees, deployed revisions, domains, public routes, cloud accounts, hosts, services, databases, queues, object stores, webhooks, identities, and backups.
- Identify business-critical data and dependencies.
- Set RPO and RTO per system; verify the backup design can actually meet them.
- Map owners for risk, remediation, incident command, cloud accounts, DNS/tunnels, backups, and recovery credentials.
- Record provider shared-responsibility boundaries.
- Review exceptions at expiry; an undated exception is a failed control.

### Evidence quality

- Preserve command, target, timestamp, exit code, tool version, sanitized result, and deployed hash.
- Distinguish configured, effective, externally verified, and recovery-tested states.
- Treat static findings as leads until runtime or code-path evidence confirms impact.
- Preserve negative controls: invalid auth, wrong role, wrong object, expired token, replay, oversize input, and failed restore.
- Do not store secret values, customer content, raw tokens, private keys, or full sensitive requests in reports.

### Daily sensors

- New P0/P1 findings and expired exceptions.
- Repository visibility changes and secret exposure.
- New public routes/listeners and firewall drift.
- Failed/stale backups and restore markers.
- Failed services, disk pressure, pending reboot, certificate expiry.
- New privileged identities, keys, roles, or access grants.
- High/critical applicable advisories, especially CISA KEV.
- Security workflow/branch protection drift.

## 2. Repository hygiene

### Secrets

- No live secret, private key, credential file, database dump, session, or production environment file is tracked.
- Run vendor plus ecosystem-specific Gitleaks rules against current changes and full history.
- Inspect untracked non-ignored files; do not assume `.gitignore` prevents earlier commits.
- Keep secret scanners on every protected branch and fail closed in CI.
- Do not broadly allowlist tests, examples, fixtures, or documentation.
- Rotate/revoke after exposure; deleting the line or privatizing a repository is not rotation.
- Verify the old value fails and active consumers use the replacement.

### Repository state

- Commit lockfiles and use frozen installation.
- Keep deployable source, migrations, service units, proxy config, backup/restore scripts, and deterministic verification in version control.
- Keep generated artifacts, local databases, uploads, backups, logs, and caches out of source control unless an explicit reviewed fixture requires them.
- Track deployed revision and compare it with approved source.
- Inventory dirty production trees and unexplained local patches.
- Require review for high-risk paths: auth, authorization, billing, webhooks, deployment, CI, migrations, secrets, backups, and cloud policy.

### Static review leads

- Credential material in URL query parameters.
- General hashes labeled as HMAC or password hashing.
- In-memory security counters in horizontally scaled or restartable services.
- Client forwarding headers trusted without an edge overwrite policy.
- Public wildcard route prefixes.
- State-changing verbs called by GET/HEAD handlers.
- Webhooks without raw-body signature, timestamp/event replay, or idempotency logic.
- Upload handlers without size/type/path/authorization boundaries.

## 3. CI/CD and supply chain

### Workflow trust

- Pin third-party actions to a full 40-character commit SHA and document the human-readable release.
- Default workflow token permissions to read-only; grant narrow job-level writes.
- Treat `pull_request_target`, self-hosted runners, reusable workflows, and privileged deploy environments as high-risk boundaries.
- Do not interpolate untrusted event fields into shell scripts.
- Separate untrusted build/test from trusted publish/deploy jobs.
- Protect environments with approval where irreversible production mutation exists.
- Restrict OIDC trust by repository, branch/tag, workflow, and environment.

### Dependencies and artifacts

- Scan the exact lockfiles and runtime artifacts, not only manifests.
- Block applicable critical/high findings; document reachability evidence for exceptions.
- Use supported runtimes/frameworks and monitor advisories/KEV.
- Verify build provenance/signatures where available.
- Ensure artifacts exclude `.git`, environment files, keys, dumps, backups, uploads, source maps, development tools, and local state.
- Use non-root minimal runtime images and a read-only filesystem where feasible.
- Scan container base image and operating-system packages.
- Record artifact digest and compare at deployment.

### Deployment integrity

- Deploy from a clean reviewed revision.
- Use wrappers with explicit secret/state exclusions; inspect `rsync --delete` carefully.
- Preserve rollback artifact and database forward-recovery plan.
- Verify environment-file hash before/after without reading values.
- Re-run health, auth, authorization, backup, and prior-incident regression sensors after deployment.

## 4. ERP and application security

### Route matrix

For every route record method, path, public/authenticated state, roles, object ownership, tenant boundary, side effects, sensitive fields, rate limit, audit event, and tests.

- Default-deny and keep a small exact public allowlist.
- Require server-side role and object-level authorization for every client-supplied identifier.
- Use high-entropy capabilities only when public sharing is intentional; scope, expire, and revoke them.
- Return minimal fields and avoid enumeration differences.
- Keep GET/HEAD side-effect-free.
- Recheck authorization inside server actions, jobs, exports, and message handlers.

### Authentication and sessions

- Use current password hashing such as Argon2id with safe parameters.
- Require phishing-resistant MFA for privileged administration when supported.
- Rate-limit by account plus trusted network identity using durable shared storage.
- Overwrite or validate forwarding headers at the trusted proxy.
- Use Secure, HttpOnly, SameSite cookies with bounded expiry.
- Rotate session identifiers after authentication or privilege changes.
- Revoke on password reset, role change, disablement, departure, and suspected theft.
- Validate SSO signature, issuer, audience, issued-at, expiry, nonce/state, and revocation.
- Use constant-time comparison for secret-derived authenticators.
- Keep bearer/session tokens out of URLs, logs, analytics, referrers, and screenshots.

### Browser and API controls

- Protect cookie-authenticated writes with CSRF tokens or strict origin validation.
- Define narrow CORS; never reflect arbitrary origins with credentials.
- Enforce HTTPS redirect and HSTS after all required subdomains are ready.
- Add CSP, frame protection, content-type options, referrer policy, and deliberate browser feature policy.
- Remove version headers and production source maps unless protected.
- Bound request body, headers, uploads, page size, exports, image transforms, searches, polling, queues, timeouts, and concurrency.
- Validate input types, lengths, enums, identifiers, and state transitions server-side.
- Parameterize database queries and constrain ORM filters/order fields.
- Log security events without secret or business-content payloads.

### Webhooks and integrations

- Verify signatures over raw bytes before parsing or side effects.
- Compare in constant time and use environment-specific secrets.
- Reject missing, invalid, stale, replayed, and oversized requests.
- Deduplicate by provider event ID and make processing idempotent.
- Rate-limit before expensive work.
- Bound outbound retries, sign callbacks, and reconcile missed callbacks through polling.
- Treat third-party payloads and downloaded media as untrusted.

### Files and media

- Enforce count, size, content signature, allowed type, randomized storage name, and path containment.
- Store outside executable/web roots.
- Serve through authorization or short-lived signed links.
- Reject traversal, alternate encodings, separators, double extensions, and unsafe active content.
- Include every upload/attachment directory in backup and restore tests.

## 5. VPS and runtime

### Identity and administration

- Use a named key-only administrator over a private management plane.
- Disable direct root login after tested cutover.
- Inventory full key fingerprints, owners, purposes, creation, and expiry; comments are not identity.
- Disable password, keyboard-interactive, X11, agent forwarding, TCP forwarding, and tunnels unless explicitly needed.
- Separate administrative, application, database, migration, and backup identities.
- Keep a provider-console recovery path and second SSH session during changes.

### Network and proxy

- Default-deny at provider and host firewalls.
- Expose only documented web listeners; verify externally.
- Bind application, database, cache, metrics, and admin ports to loopback/private interfaces.
- Restrict outbound destinations where practical.
- Make HTTP port 80 redirect to the identical HTTPS URL and never render login.
- Use TLS 1.2/1.3, automated renewal, and expiry alerts.
- Add body/header/time limits and trusted proxy handling.

### Service isolation

- Run each service as a dedicated non-root account with no interactive shell or sudo.
- Require `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem`, `ProtectHome`, kernel/control-group protections, SUID restrictions, a strict umask, and explicit writable paths as compatible.
- Keep secret files 0600/0640 and outside web/artifact roots.
- Set resource limits and restart policy without creating crash loops.
- Use `systemd-analyze security` as a review aid, then test actual database/upload/runtime access.

### Host maintenance

- Enable automatic security metadata/updates with controlled reboot policy.
- Track pending reboot and unsupported releases.
- Keep fail2ban or an equivalent layer for exposed authentication.
- Keep persistent bounded logs and remote copies.
- Use auditd/integrity monitoring from a known-clean baseline.
- Alert on failed services, new listeners, disk/inode pressure, and package drift.
- Rebuild rather than “clean and keep” after confirmed root compromise.

## 6. Cloud and IAM

### Identity

- Inventory human, service, federated, break-glass, and third-party principals.
- Enforce MFA for privileged human access and prefer phishing-resistant methods.
- Remove inactive keys and accounts; rotate long-lived service credentials.
- Use narrow roles, conditions, resource scope, and short-lived federation/OIDC.
- Separate data-plane tokens from policy/retention/identity management.
- Alert on root/owner use and privilege changes.

### Network and edge

- Inventory public IPs, security groups/firewalls, load balancers, tunnels, DNS, certificates, WAF/rate limits, and origin exposure.
- Ensure tunnel/DNS configuration has one clear owner and boot-time health sensor.
- Prevent origin bypass where the edge is the security boundary.
- Review metadata-service protections and private service endpoints.
- Validate egress and cross-account connectivity.

### Storage and data

- Block public access by default and review every exception.
- Enable encryption, versioning, deletion protection, and immutable retention where required.
- Keep bucket-lock/lifecycle permissions off production hosts.
- Log object access and policy changes.
- Classify data and constrain region/replication per contract.
- Inventory snapshots and verify they are independent enough for the threat model.

### Visibility and cost abuse

- Enable control-plane, identity, network, storage, and security logs.
- Deliver alerts outside the affected account when feasible.
- Detect disabled logging, policy drift, new principals, public exposure, unusual exports, key use, and spend spikes.
- Set budgets/quotas without treating them as denial-of-service protection.

## 7. Backup and ransomware resilience

### Coverage

- Databases, uploads, attachments, object storage, generated documents, configuration, service units, proxy/tunnel config, infrastructure code, secrets inventory, and release artifacts are mapped.
- Each asset has RPO/RTO, schedule, retention, owner, alert, and restore procedure.
- Backup jobs use consistent snapshots or application-native methods.

### Isolation and immutability

- Copies are encrypted off-host with unique versioned object keys.
- Production credentials cannot overwrite/delete history or change lock/lifecycle policy.
- Object lock/immutable retention covers the recovery window.
- Retention cleanup is provider-side and cannot defeat the lock.
- Critical systems have a second provider/offline layer.
- Backup alerts leave through an independent path.
- Never use destructive remote sync against the protected history prefix.

### Restore proof

- Restore into an isolated database/filesystem/account.
- Verify schema, row/content expectations, attachments, permissions, and application startup.
- Confirm recovered service behavior with synthetic smoke tests.
- Measure recovery duration and compare to RTO.
- Confirm snapshot age/data point against RPO.
- Record snapshot identity, hash, tool versions, result, and cleanup.
- Repeat quarterly and after schema/storage redesign.

Archive/checksum/listing tests are useful early corruption sensors but never replace restore proof.

## 8. Detection and response

### Detection

- Forward auth, authorization, audit, firewall, cloud control-plane, application, backup, and security-tool events off the primary system.
- Alert on new listeners, keys/accounts, privilege changes, failed logins, authorization denials, exports, webhook failures/replays, disabled logging, backup failure, stale restore, integrity drift, certificate expiry, and spend anomalies.
- Test alert delivery and on-call ownership.
- Keep clocks synchronized and timestamps explicit.

### Incident readiness

- Maintain current contacts, escalation, legal/contract obligations, asset/data-flow maps, clean workstation path, provider console access, rebuild automation, golden images, restore steps, DNS/tunnel map, and secret-rotation order.
- Define evidence preservation and communications channels independent of the affected system.
- Exercise ransomware, leaked credential, public storage, authorization bypass, and provider-account loss scenarios.

### Suspected compromise

- Preserve volatile and durable evidence before changing state when safe.
- Isolate access with authorization; avoid destroying logs.
- Rotate credentials from a clean workstation in dependency order.
- Determine scope across reused credentials, hosts, cloud accounts, CI, and backups.
- Rebuild from trusted images/artifacts and restore known-good data.
- Monitor for re-entry and close the initial access path.

## 9. Safe test matrix

Use explicit authorization, synthetic data, bounded request counts, and before/after state sensors.

- External port list versus approved inventory.
- HTTP redirect, TLS versions, certificate chain/renewal, and headers.
- Sensitive paths: environments, VCS, backups, dumps, package metadata, debug/status, source maps, traversal encodings.
- Missing/invalid/expired auth; disabled account; role boundary; session revocation.
- Object-ID substitution across two synthetic accounts/tenants and nonexistent objects.
- GET/HEAD before/after database or event counts.
- Small bounded rate-limit test, forged forwarding header, and restart persistence in staging.
- CSRF/origin rejection and CORS non-reflection.
- Invalid/missing/replayed/oversized webhook signatures.
- Upload type/path/size rejection and media authorization.
- Dependency/secret scan of exact deployed artifact.
- Isolated restore and application smoke test.

Stop on real content, unexpected external message/payment/order, availability effect, authorization boundary ambiguity, or legal/identity gate.

## 10. Finding closure

Each finding contains:

- stable fingerprint and rule;
- asset and repository/revision/deployment identity;
- severity and confidence;
- sanitized evidence and deterministic reproduction boundary;
- business impact and blast radius;
- root cause, not only symptom;
- remediation and rollback plan;
- verification command/sensor;
- owner, due date, exception expiry if any;
- first/last seen and closure date.

Close only after the original sensor passes, bypass variants are tested, deployed state is verified, and no unintended mutation occurred. Preserve regression tests for every real incident.
