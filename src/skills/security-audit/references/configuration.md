# Scanner configuration

## Contents

1. Discovery model
2. Modes and commands
3. Output and state
4. Suppressions
5. Optional tools
6. Exit behavior
7. Scheduling

## 1. Discovery model

With no `--repo`, the scanner calls `ghq list -p`. If `ghq` is unavailable or returns no repository, it scans the current Git repository.

Discovery records three different counts:

- checkout paths: every worktree or clone returned by discovery;
- Git histories: checkout paths grouped by absolute Git common directory;
- scanned revisions: identical clean revisions of one history are scanned once, while distinct or dirty worktrees remain separate.

This distinction prevents duplicated findings without hiding branch-only security controls or uncommitted work.

Use repeated `--repo` options to scan explicit targets. Use repeated `--owner` options to filter discovery by remote/path owner. Owner filtering does not grant authorization; it only narrows local input.

## 2. Modes and commands

Daily scan:

```bash
python3 scripts/security_audit.py daily
```

Deep scan with a required secret scanner:

```bash
python3 scripts/security_audit.py deep --require-gitleaks
```

One repository without Gitleaks:

```bash
python3 scripts/security_audit.py daily --repo /path/to/repo --no-gitleaks
```

Test without updating state:

```bash
python3 scripts/security_audit.py daily --repo /path/to/repo --no-state --output-dir /tmp/security-audit
```

Daily mode performs current-tree controls, workflow/deploy/runtime heuristics, dirty-file secret checks, and an incremental commit scan when a prior head exists. On first use it scans the latest commit and reports that a deep history baseline is still due.

Deep mode performs the same checks plus full-history Gitleaks and deeper source heuristics. Optional dependency/container tools remain explicit coverage: missing tools are INFO, never PASS.

## 3. Output and state

Default base directory:

```text
~/.local/state/security-audit/
```

Each run writes a timestamped directory containing:

- `report.json`: structured sanitized findings and inventory;
- `report.md`: concise prioritized report;
- no secret values or source snippets.

State defaults to `~/.local/state/security-audit/state.json`. It stores only repository identifiers, heads, finding fingerprints, first/last seen timestamps, and deep-baseline heads. It must never store matched secret material.

Use `--state PATH` and `--output-dir PATH` for isolated automation. `--no-state` prevents reading and writing comparison state.

Finding status is:

- `new`: fingerprint absent from prior state;
- `existing`: fingerprint present in prior state;
- `suppressed`: valid matching exception;
- `expired-suppression`: exception expired or malformed and the finding remains active.

## 4. Suppressions

Create `.security-audit.json` at a repository root only after confirming a false positive or accepting risk. Example:

```json
{
  "suppressions": [
    {
      "rule": "docker-missing-nonroot-account",
      "path": "fixtures/Dockerfile",
      "reason": "Non-running documentation fixture",
      "owner": "platform-team",
      "expires": "2026-09-30"
    }
  ]
}
```

All four fields are mandatory. `expires` is an ISO date and must be in the future. `path` is repository-relative and may be omitted only for a repository-wide exception. A suppression may match `fingerprint` instead of `rule`.

Never suppress a secret finding without rotating/revoking the value and verifying the old value fails. Never suppress a restore failure because a local archive exists.

## 5. Optional tools

Gitleaks is integrated and redacted. Resolution order uses `PATH`, then common local install locations. The bundled config extends default rules with measured Telegram, ecosystem service-key, generic credential assignment, and loose Anthropic formats.

Deep review can additionally use these tools when installed:

- OSV-Scanner for lockfiles and reachable dependency analysis;
- OpenSSF Scorecard for repository security health;
- Trivy for images, filesystems, IaC, and dependency artifacts;
- Semgrep or CodeQL for data-flow and authorization review.

The script does not auto-install or auto-fix. Pin and verify tool releases through the normal software-supply process.

## 6. Exit behavior

Default exit is zero after a completed scan even when findings exist; scheduled jobs must still deliver the report. Scanner/runtime errors return 2.

Use `--fail-on P0`, `P1`, `P2`, or `P3` to return 1 when an unsuppressed finding at or above that threshold exists. CI should normally use `--fail-on P1` after an accepted baseline exists.

`--require-gitleaks` returns 2 when Gitleaks is unavailable or fails. Without it, missing Gitleaks is an INFO coverage finding.

## 7. Scheduling

Run exactly one scheduler per fleet. Prefer a one-shot or locked timer that refuses overlap. Keep output outside repositories and retain sanitized reports according to incident-evidence policy.

Suggested cadence:

- daily: current revisions, dirty files, incremental secrets, exposed control changes;
- weekly: deep history, dependency/container/IaC tools, cloud IAM, VPS drift;
- monthly: access/key inventory, incident contacts, provider configuration drift;
- quarterly and after storage/schema redesign: isolated restore drill;
- immediately: after public exposure, secret leak, suspicious process, authorization bypass, or failed backup.
