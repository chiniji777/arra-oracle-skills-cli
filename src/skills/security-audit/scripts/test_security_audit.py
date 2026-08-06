#!/usr/bin/env python3

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("security_audit.py")


def command(*arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(arguments),
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=True,
    )


def write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, "utf-8")


def initialize(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True)
    command("git", "init", "-q", cwd=root)
    command("git", "config", "user.email", "security-audit@example.invalid", cwd=root)
    command("git", "config", "user.name", "Security Audit Fixture", cwd=root)
    for relative, content in files.items():
        write(root, relative, content)
    command("git", "add", ".", cwd=root)
    command("git", "commit", "-qm", "fixture", cwd=root)


def risky_files() -> dict[str, str]:
    return {
        ".env": "DO_NOT_LEAK_SENTINEL=true\n",
        ".gitignore": "node_modules/\n",
        "package.json": '{"name":"risky-fixture","version":"1.0.0"}\n',
        "backups/prod.db": "synthetic fixture\n",
        ".github/workflows/ci.yml": """name: ci
on:
  pull_request_target:
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""",
        "deploy/app.service": """[Service]
User=root
ExecStart=/usr/bin/node server.js
""",
        "Dockerfile": "FROM node:22\nCMD [\"node\", \"server.js\"]\n",
        "scripts/backup.sh": "#!/bin/sh\nrclone sync /srv/data r2:protected/history\n",
        "scripts/restore-check.sh": "#!/bin/sh\ngunzip -t latest.sql.gz\npg_restore --list latest.dump\n",
        "src/auth/rate-limit.ts": "const attempts = new Map<string, number>();\n",
        "src/auth/proxy.ts": "const ip = headers.get(\"x-forwarded-for\")?.split(\",\")[0];\n",
        "src/auth/token.ts": """const hasher = new Bun.CryptoHasher("sha256");
const token = url.searchParams.get("token");
""",
        "src/api/webhook/route.ts": "export async function POST(req: Request) { return Response.json(await req.json()); }\n",
    }


def safe_files() -> dict[str, str]:
    return {
        ".gitignore": ".env*\n!.env.example\nnode_modules/\n",
        "package.json": '{"name":"safe-fixture","version":"1.0.0"}\n',
        "package-lock.json": '{"name":"safe-fixture","version":"1.0.0","lockfileVersion":3,"packages":{}}\n',
        ".github/workflows/ci.yml": """name: ci
on: [push]
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
""",
        "deploy/app.service": """[Service]
User=app-runtime
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ExecStart=/usr/bin/node server.js
""",
        "Dockerfile": "FROM node:22\nUSER 10001\nCMD [\"node\", \"server.js\"]\n",
        "scripts/backup.sh": "#!/bin/sh\nrclone copyto /srv/data r2:locked/snapshot-unique --s3-no-check-bucket\n",
        "scripts/restore.sh": "#!/bin/sh\ncreatedb isolated_restore\npg_restore -d isolated_restore latest.dump\n./scripts/smoke.sh\n",
        "docs/backup.md": "Historical warning: never run rclone sync against protected history.\n",
        "src/api/webhook/route.ts": "export async function POST(req: Request) { verifyWebhookSignature(req); return new Response(null); }\n",
    }


class SecurityAuditTests(unittest.TestCase):
    def run_scan(self, repo: Path, output: Path, state: Path | None = None) -> dict:
        arguments = [
            "python3", str(SCRIPT), "daily", "--repo", str(repo),
            "--output-dir", str(output), "--no-gitleaks",
        ]
        if state:
            arguments.extend(["--state", str(state)])
        else:
            arguments.append("--no-state")
        command(*arguments)
        return json.loads((output / "report.json").read_text("utf-8"))

    def test_risky_fixture_detects_measured_regressions_without_leaking_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = base / "risky"
            initialize(repo, risky_files())
            report = self.run_scan(repo, base / "out")
            rules = {item["rule"] for item in report["findings"]}
            expected = {
                "tracked-sensitive-file",
                "tracked-backup-artifact",
                "missing-lockfile",
                "workflow-action-not-sha-pinned",
                "workflow-write-all",
                "workflow-pull-request-target",
                "systemd-root-service",
                "systemd-sandbox-gap",
                "docker-missing-nonroot-account",
                "backup-remote-destructive",
                "backup-integrity-not-restore",
                "rate-limit-in-memory",
                "forwarded-header-first-value",
                "credential-in-query-parameter",
                "auth-generic-hash-review",
                "webhook-signature-unseen",
            }
            self.assertTrue(expected.issubset(rules), expected - rules)
            serialized = json.dumps(report)
            self.assertNotIn("DO_NOT_LEAK_SENTINEL", serialized)
            self.assertEqual(report["inventory"]["git_histories"], 1)

    def test_safe_fixture_has_no_active_p0_or_p1(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = base / "safe"
            initialize(repo, safe_files())
            report = self.run_scan(repo, base / "out")
            active = [item for item in report["findings"] if item["status"] != "suppressed"]
            self.assertFalse([item for item in active if item["severity"] in {"P0", "P1"}], active)

    def test_state_marks_repeat_findings_existing_and_suppression_requires_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = base / "risky"
            initialize(repo, risky_files())
            state = base / "state.json"
            first = self.run_scan(repo, base / "out-1", state)
            second = self.run_scan(repo, base / "out-2", state)
            self.assertTrue(any(item["status"] == "new" for item in first["findings"]))
            self.assertTrue(all(item["status"] in {"existing", "suppressed"} for item in second["findings"]))

            write(repo, ".security-audit.json", json.dumps({
                "suppressions": [{
                    "rule": "docker-missing-nonroot-account",
                    "path": "Dockerfile",
                    "reason": "Synthetic scanner fixture",
                    "owner": "security-test",
                    "expires": "2099-12-31",
                }]
            }))
            third = self.run_scan(repo, base / "out-3", state)
            docker = next(item for item in third["findings"] if item["rule"] == "docker-missing-nonroot-account")
            self.assertEqual(docker["status"], "suppressed")


if __name__ == "__main__":
    unittest.main()
