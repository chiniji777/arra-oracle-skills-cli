---
name: security-audit
description: Run evidence-based, read-only security reviews across Git repositories, ERP/web applications, CI/CD, cloud accounts, Linux VPS hosts, and backup/recovery systems. Use for daily security checks, fleet-wide audits, ransomware-readiness reviews, secret and dependency exposure checks, cloud/IAM reviews, safe authorized penetration-test planning, incident triage, or verifying that security fixes and restores actually work.
---

# security-audit

Treat security as a continuous evidence loop: inventory, detect change, verify controls, prioritize exploitable paths, and prove recovery. Do not equate configuration, archive integrity, or a scanner score with a working control.

## Safety contract

- Start read-only. Do not change production, cloud policy, firewall, identity, DNS, storage retention, backup lifecycle, or application state unless the request explicitly authorizes that mutation.
- Never print secret values, customer content, private keys, session material, or full request bodies. Preserve only sanitized paths, fingerprints, counts, hashes, timestamps, and status codes.
- Do not brute-force, persist, exfiltrate, evade detection, degrade availability, or run destructive payloads. Use synthetic records and bounded probes only after the exact target and actions are authorized.
- Stop on real customer data, legal/identity/2FA gates, unexpected external side effects, or evidence of active compromise. Preserve minimal evidence and escalate.
- Keep findings separate from hypotheses. A static heuristic is a review lead until a deterministic sensor confirms it.

## Choose a mode

- **Daily**: scan every discovered checkout, deduplicate identical clean revisions, compare with prior state, inspect repository and deployment controls, and run incremental secret checks when Gitleaks is available.
- **Deep**: add full-history Gitleaks, extended source heuristics, dependency/container tooling when installed, cloud/VPS evidence, and backup restore proof. Run weekly, before a release, after an incident, or when onboarding an existing system.
- **Incident**: preserve evidence first, isolate only with authorization, rotate from a clean workstation, rebuild from trusted artifacts, and restore known-good data. Read `references/control-catalog.md` sections 8–9.
- **Targeted**: pass one or more `--repo` values, then review only the relevant application, host, cloud account, or backup chain.

## Daily repository scan

Run from this skill directory:

```bash
python3 scripts/security_audit.py daily
```

Useful variants:

```bash
python3 scripts/security_audit.py daily --repo /path/to/repo
python3 scripts/security_audit.py daily --owner chiniji777 --owner Soul-Brews-Studio
python3 scripts/security_audit.py deep --owner chiniji777 --require-gitleaks
python3 scripts/security_audit.py daily --fail-on P1
```

The scanner is read-only for target repositories. It writes sanitized JSON, Markdown, and state under `~/.local/state/security-audit/` unless overridden. Read `references/configuration.md` before changing discovery, suppressions, state, or exit policy.

Interpret output this way:

1. Triage new P0/P1 findings first.
2. Confirm exploitability and blast radius with a deterministic, non-destructive sensor.
3. Group duplicates by root cause; do not count mirrored worktrees as separate vulnerabilities.
4. Assign an owner, remediation sensor, and deadline.
5. Suppress only a verified false positive or accepted exception with reason, owner, and expiry.
6. Re-run and require the original regression sensor to pass.

## Complete review workflow

### 1. Inventory and threat model

Inventory repositories, deployed revisions, public routes, domains, cloud accounts, VPS hosts, service identities, databases, object stores, webhooks, third parties, secrets, backup paths, and recovery dependencies. Map the system to Govern, Identify, Protect, Detect, Respond, and Recover.

Define critical data, RPO/RTO, trust boundaries, attacker outcomes, and the exact scope authorized for testing. Record checkout count, unique Git histories, unique revisions, and dirty worktrees separately.

### 2. Repository and supply chain

Run the scanner, then inspect applicable lockfiles, CI token permissions, action pinning, protected branches, review requirements, build provenance, artifact contents, dependency advisories, secret history, and deploy drift. Prefer OSV-Scanner, OpenSSF Scorecard, Trivy, Semgrep, or ecosystem-native read-only checks when installed; record missing coverage rather than pretending it passed.

Never run an automated dependency fix during an audit. Review `references/control-catalog.md` sections 2–3.

### 3. ERP and application controls

Build a route matrix containing method, path, authentication, role, object ownership, side effects, returned sensitive fields, rate limit, and audit event. Verify server-side authorization for every client-supplied identifier, side-effect-free GET/HEAD, session expiry/revocation, CSRF/origin policy, trusted proxy handling, webhook signature/replay controls, upload containment, resource bounds, and security headers.

Use two synthetic identities or tenants for object-ID substitution. A UUID is not authorization. Read `references/control-catalog.md` section 4.

### 4. VPS and runtime

Invoke `$deploy-vps` for a full host audit or secure provisioning. For an existing host, run its read-only `scripts/audit.sh` first. Verify private administration, named keys by fingerprint, non-root services, systemd sandboxing, loopback databases/apps, provider plus host firewall, HTTPS redirect, patch state, remote logs, and outbound containment.

Do not apply a hardening script blindly to production. Plan rollback and keep a recovery session. Read `references/control-catalog.md` section 5.

### 5. Cloud and IAM

Use read-only provider APIs or consoles. Inventory principals, MFA, inactive keys, broad roles, service tokens, public buckets, storage locks, deletion protection, audit logs, alert delivery, network rules, DNS/tunnel ownership, snapshots, budgets, and configuration drift. Keep bucket-policy and retention-management credentials off production hosts.

Review the provider shared-responsibility model and `references/control-catalog.md` section 6 before rating a control.

### 6. Backup and ransomware resilience

Trace every critical database, upload directory, object store, configuration file, and release artifact to its recovery copy. Require unique versioned objects, off-host encryption, immutable retention, a credential that cannot delete history, independent failure alerts, and a second layer for critical systems.

An archive listing, checksum, `gunzip -t`, `pg_restore --list`, or copied file is not a restore drill. Restore into isolation, validate application-level content, start the application when feasible, measure duration, and record the source snapshot. Read `references/control-catalog.md` section 7.

### 7. Safe validation and closure

Use bounded external checks for ports, redirect/TLS/headers, sensitive paths, CORS, TRACE, invalid/replayed webhooks, authorization boundaries, rate-limit spoof resistance, source maps, and the exact deployed artifact. Stop before customer or third-party mutation.

Close a finding only when the original failing sensor passes and no bypass path remains. Report P0/P1 first, then P2/P3, passed controls, blind spots, and the next scheduled deep scan/restore drill.

## Severity and evidence

- **P0**: active compromise, exposed live secret, public sensitive-data read/write, remote-code execution, or recoverability failure during an incident. Contain immediately.
- **P1**: directly exploitable high-impact path or backup/control design that makes a single compromise catastrophic. Fix urgently.
- **P2**: meaningful hardening or detection gap requiring planned remediation.
- **P3**: defense-in-depth or hygiene improvement.
- **INFO**: inventory, capability, or coverage note.

Every finding needs: asset, rule, severity, confidence, sanitized evidence, business impact, reproduction boundary, remediation, verification sensor, owner, and due/expiry date. Use `references/control-catalog.md` for control expectations and `references/internal-lessons.md` for fleet regressions that must not return.

## Skill resources

- `scripts/security_audit.py` — fleet/current-revision scanner with state, suppressions, and redacted Gitleaks integration.
- `scripts/gitleaks.toml` — default plus measured ecosystem-specific secret patterns.
- `scripts/test_security_audit.py` — isolated regression fixtures.
- `references/configuration.md` — CLI, state, output, and suppression contract.
- `references/control-catalog.md` — repository, application, VPS, cloud, backup, detection, and incident controls.
- `references/internal-lessons.md` — reusable failures and working patterns found across the repository fleet.
- `references/standards.md` — current primary standards and tool references.
