#!/usr/bin/env python3
"""Read-only repository fleet security scanner with redacted evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable


SEVERITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "INFO": 4}
SOURCE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cs", ".go", ".java", ".js", ".jsx", ".mjs",
    ".cjs", ".php", ".py", ".rb", ".rs", ".sh", ".sql", ".ts", ".tsx",
}
TEXT_EXTENSIONS = SOURCE_EXTENSIONS | {
    ".conf", ".ini", ".json", ".md", ".service", ".timer", ".toml", ".yaml", ".yml",
}
SKIP_PARTS = {
    ".git", ".next", ".turbo", "build", "coverage", "dist", "node_modules", "target", "vendor",
}
SENSITIVE_NAMES = {
    ".env", ".env.local", ".env.production", ".netrc", ".npmrc", ".pypirc",
    "credentials.json", "id_dsa", "id_ed25519", "id_rsa", "service-account.json",
}
SENSITIVE_SUFFIXES = {".key", ".p12", ".pfx", ".ppk"}
BACKUP_SUFFIXES = {".bak", ".db", ".dump", ".sqlite", ".sqlite3", ".sql"}
SOURCE_PATH_HINT = re.compile(
    r"(^|/)(api|app|auth|backup|cloud|deploy|docker|infra|middleware|nginx|proxy|rate|restore|route|security|server|service|systemd|webhook)(/|[-_.])",
    re.I,
)


@dataclass
class Checkout:
    root: Path
    common_dir: Path
    head: str
    dirty: bool
    repo_id: str
    branch: str


@dataclass
class Finding:
    rule: str
    severity: str
    confidence: str
    repo: str
    path: str
    line: int | None
    title: str
    impact: str
    remediation: str
    sensor: str
    fingerprint: str
    status: str = "new"
    worktrees: list[str] = field(default_factory=list)


class ScanFailure(RuntimeError):
    pass


def run(command: list[str], cwd: Path | None = None, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def git(root: Path, *arguments: str, timeout: int = 30) -> str:
    result = run(["git", "-C", str(root), *arguments], timeout=timeout)
    if result.returncode != 0:
        raise ScanFailure(f"git command failed for {root.name}")
    return result.stdout


def stable_hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()


def repository_id(root: Path) -> str:
    result = run(["git", "-C", str(root), "remote", "get-url", "origin"])
    remote = result.stdout.strip() if result.returncode == 0 else ""
    match = re.search(r"github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?$", remote)
    if match:
        return f"github.com/{match.group(1)}/{match.group(2)}"
    return f"local/{root.name}-{stable_hash(str(root.resolve()))[:8]}"


def absolute_common_dir(root: Path) -> Path:
    result = run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"])
    if result.returncode == 0:
        return Path(result.stdout.strip()).resolve()
    raw = git(root, "rev-parse", "--git-common-dir").strip()
    path = Path(raw)
    return (root / path).resolve() if not path.is_absolute() else path.resolve()


def owner_matches(root: Path, owners: list[str]) -> bool:
    if not owners:
        return True
    repo = repository_id(root).lower()
    normalized = str(root).lower().replace("\\", "/")
    return any(f"/{owner.lower()}/" in f"/{repo}/" or f"/{owner.lower()}/" in normalized for owner in owners)


def discover(explicit: list[str], owners: list[str]) -> tuple[list[Checkout], dict[str, int]]:
    candidates: list[Path] = []
    if explicit:
        candidates = [Path(value).expanduser().resolve() for value in explicit]
    elif shutil.which("ghq"):
        result = run(["ghq", "list", "-p"], timeout=60)
        if result.returncode == 0:
            candidates = [Path(line).expanduser().resolve() for line in result.stdout.splitlines() if line.strip()]
    if not candidates:
        candidates = [Path.cwd().resolve()]

    checkouts: list[Checkout] = []
    seen_roots: set[Path] = set()
    for candidate in candidates:
        result = run(["git", "-C", str(candidate), "rev-parse", "--show-toplevel"])
        if result.returncode != 0:
            continue
        root = Path(result.stdout.strip()).resolve()
        if root in seen_roots or not owner_matches(root, owners):
            continue
        seen_roots.add(root)
        status = git(root, "status", "--porcelain=v1")
        checkouts.append(
            Checkout(
                root=root,
                common_dir=absolute_common_dir(root),
                head=git(root, "rev-parse", "HEAD").strip(),
                dirty=bool(status.strip()),
                repo_id=repository_id(root),
                branch=git(root, "branch", "--show-current").strip() or "detached",
            )
        )

    grouped: dict[str, Checkout] = {}
    worktree_paths: dict[str, list[str]] = {}
    for checkout in sorted(checkouts, key=lambda item: str(item.root)):
        key_parts = [str(checkout.common_dir), checkout.head]
        if checkout.dirty:
            key_parts.append(str(checkout.root))
        key = stable_hash(*key_parts)
        grouped.setdefault(key, checkout)
        worktree_paths.setdefault(key, []).append(str(checkout.root))

    representatives = list(grouped.values())
    for checkout in representatives:
        key_parts = [str(checkout.common_dir), checkout.head]
        if checkout.dirty:
            key_parts.append(str(checkout.root))
        setattr(checkout, "_worktrees", worktree_paths[stable_hash(*key_parts)])

    inventory = {
        "checkout_paths": len(checkouts),
        "git_histories": len({str(item.common_dir) for item in checkouts}),
        "scanned_revisions": len(representatives),
        "dirty_worktrees": sum(1 for item in checkouts if item.dirty),
    }
    return representatives, inventory


def tracked_files(root: Path) -> list[str]:
    output = git(root, "ls-files", "-z", timeout=60)
    return [value for value in output.split("\0") if value]


def safe_text(root: Path, relative: str, limit: int = 1_500_000) -> str:
    path = root / relative
    try:
        if not path.is_file() or path.stat().st_size > limit:
            return ""
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return ""


def first_line(text: str, pattern: str, flags: int = 0) -> int | None:
    match = re.search(pattern, text, flags)
    return text.count("\n", 0, match.start()) + 1 if match else None


def candidate_source(relative: str) -> bool:
    path = Path(relative)
    if any(part in SKIP_PARTS for part in path.parts):
        return False
    if path.name.lower() in {"dockerfile", "containerfile"}:
        return True
    if path.suffix.lower() not in TEXT_EXTENSIONS:
        return False
    return bool(SOURCE_PATH_HINT.search(relative)) or relative.startswith(".github/workflows/")


def is_fixture_or_document(relative: str) -> bool:
    parts = {part.lower() for part in Path(relative).parts}
    return bool(parts & {"docs", "doc", "fixture", "fixtures", "memory", "test", "tests", "ψ"})


def is_runtime_control(relative: str) -> bool:
    path = Path(relative)
    if is_fixture_or_document(relative):
        return False
    return path.suffix.lower() in SOURCE_EXTENSIONS | {".conf", ".service", ".timer", ".yaml", ".yml"}


class RepositoryScan:
    def __init__(self, checkout: Checkout, mode: str, prior: dict[str, Any]):
        self.checkout = checkout
        self.mode = mode
        self.prior = prior
        self.files = tracked_files(checkout.root)
        self.findings: list[Finding] = []
        self.suppressions = self.load_suppressions()
        self.worktrees = list(getattr(checkout, "_worktrees", [str(checkout.root)]))

    def load_suppressions(self) -> list[dict[str, Any]]:
        path = self.checkout.root / ".security-audit.json"
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text("utf-8"))
            return data.get("suppressions", []) if isinstance(data, dict) else []
        except (OSError, json.JSONDecodeError):
            return []

    def suppression_status(self, finding: Finding) -> str | None:
        today = dt.date.today()
        for item in self.suppressions:
            if not isinstance(item, dict):
                continue
            if item.get("fingerprint") and item.get("fingerprint") != finding.fingerprint:
                continue
            if not item.get("fingerprint") and item.get("rule") != finding.rule:
                continue
            if item.get("path") and item.get("path") != finding.path:
                continue
            required = [item.get("reason"), item.get("owner"), item.get("expires")]
            if not all(isinstance(value, str) and value.strip() for value in required):
                return "expired-suppression"
            try:
                expiry = dt.date.fromisoformat(item["expires"])
            except ValueError:
                return "expired-suppression"
            return "suppressed" if expiry >= today else "expired-suppression"
        return None

    def add(
        self,
        rule: str,
        severity: str,
        confidence: str,
        path: str,
        line: int | None,
        title: str,
        impact: str,
        remediation: str,
        sensor: str,
        identity: str = "",
    ) -> None:
        fingerprint = stable_hash(self.checkout.repo_id, rule, path, identity)[:20]
        finding = Finding(
            rule=rule,
            severity=severity,
            confidence=confidence,
            repo=self.checkout.repo_id,
            path=path,
            line=line,
            title=title,
            impact=impact,
            remediation=remediation,
            sensor=sensor,
            fingerprint=fingerprint,
            status="existing" if fingerprint in self.prior.get("fingerprints", {}) else "new",
            worktrees=self.worktrees,
        )
        suppression = self.suppression_status(finding)
        if suppression:
            finding.status = suppression
        self.findings.append(finding)

    def scan_tracked_artifacts(self) -> None:
        for relative in self.files:
            path = Path(relative)
            name = path.name.lower()
            suffix = path.suffix.lower()
            lower = relative.lower()
            fixture = any(part.lower() in {"fixture", "fixtures", "test", "tests"} for part in path.parts)
            if name in SENSITIVE_NAMES or suffix in SENSITIVE_SUFFIXES:
                severity = "P1" if fixture or name in {".npmrc", ".pypirc"} else "P0"
                self.add(
                    "tracked-sensitive-file", severity, "high", relative, None,
                    "Sensitive credential-shaped file is tracked",
                    "Repository access or publication can expose operational credentials.",
                    "Remove the file from current/history as appropriate, rotate affected material, and add a preventive gate.",
                    "Gitleaks current/history scan is clean and the revoked value fails.",
                )
            backup_path = any("backup" in part.lower() for part in path.parts)
            if suffix in BACKUP_SUFFIXES and (backup_path or name.startswith(("backup", "dump"))):
                self.add(
                    "tracked-backup-artifact", "P2" if fixture else "P1", "high", relative, None,
                    "Database or backup artifact is tracked",
                    "Snapshots can carry sensitive business data and persist through Git history.",
                    "Move operational backups outside source control; keep only synthetic reviewed fixtures.",
                    "Git history and current tree contain no operational dump artifact.",
                )
            if lower.endswith(".pem") and not any(token in name for token in ("cert", "public", "ca-")):
                self.add(
                    "tracked-pem-review", "P2", "medium", relative, None,
                    "PEM material requires classification",
                    "The file may be a private key or an intentionally public certificate.",
                    "Classify it; remove and rotate if private, or document why it is public.",
                    "Gitleaks/key inspection confirms no private key material.",
                )

    def scan_repository_basics(self) -> None:
        names = set(self.files)
        manifests = [p for p in self.files if Path(p).name in {"package.json", "pyproject.toml", "Cargo.toml", "go.mod"}]
        locks = [p for p in self.files if Path(p).name in {"bun.lock", "bun.lockb", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "Cargo.lock", "go.sum"}]
        if manifests and not locks:
            self.add(
                "missing-lockfile", "P2", "high", manifests[0], None,
                "Dependency manifest has no tracked lockfile",
                "Builds can resolve different dependency graphs and advisories over time.",
                "Commit the ecosystem lockfile and use frozen production installation.",
                "A clean frozen install uses the reviewed lockfile.",
            )
        if manifests and ".gitignore" not in names:
            self.add(
                "missing-gitignore", "P2", "high", ".gitignore", None,
                "Deployable repository has no tracked ignore policy",
                "Local secrets, build output, databases, and uploads are easier to commit accidentally.",
                "Add a reviewed ignore policy and a secret gate.",
                "A fixture secret remains untracked and the secret gate blocks staging it.",
            )
        elif ".gitignore" in names:
            text = safe_text(self.checkout.root, ".gitignore")
            if manifests and not re.search(r"(?m)^\.env(?:\*|\b)", text):
                self.add(
                    "gitignore-env-gap", "P3", "medium", ".gitignore", None,
                    "Environment files are not clearly ignored",
                    "A local production/development environment file can be staged accidentally.",
                    "Ignore environment variants while keeping reviewed example templates.",
                    "Git reports a synthetic environment file as ignored and Gitleaks blocks a forced add.",
                )
        try:
            untracked = git(self.checkout.root, "ls-files", "--others", "--exclude-standard").splitlines()
        except ScanFailure:
            untracked = []
        for relative in untracked:
            path = Path(relative)
            if path.name.lower() in SENSITIVE_NAMES or path.suffix.lower() in SENSITIVE_SUFFIXES:
                self.add(
                    "untracked-sensitive-file", "P1", "high", relative, None,
                    "Credential-shaped file is untracked and not ignored",
                    "The file can be staged accidentally or included by broad packaging/deployment.",
                    "Move it to the approved secret store and add a precise ignore rule.",
                    "Git reports the path as ignored and artifact packaging excludes it.",
                )

    def scan_workflows(self) -> None:
        for relative in [p for p in self.files if p.startswith(".github/workflows/") and Path(p).suffix in {".yml", ".yaml"}]:
            text = safe_text(self.checkout.root, relative)
            for match in re.finditer(r"(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)", text):
                target = match.group(1)
                if target.startswith("./"):
                    continue
                reference = target.rsplit("@", 1)[1] if "@" in target else ""
                if not re.fullmatch(r"[0-9a-fA-F]{40}", reference):
                    self.add(
                        "workflow-action-not-sha-pinned", "P2", "high", relative,
                        text.count("\n", 0, match.start()) + 1,
                        "Third-party workflow action is not pinned to a full commit SHA",
                        "A moved tag or compromised upstream release can change trusted CI code.",
                        "Pin the action to a reviewed 40-character commit SHA and annotate the release.",
                        "Every external uses reference resolves to an approved full SHA.",
                        identity=target.split("@", 1)[0],
                    )
            for pattern, rule, title in [
                (r"(?m)^\s*permissions:\s*write-all\s*$", "workflow-write-all", "Workflow grants write-all token permissions"),
                (r"(?m)^\s*pull_request_target\s*:", "workflow-pull-request-target", "Workflow uses the privileged pull_request_target trigger"),
            ]:
                line = first_line(text, pattern)
                if line:
                    self.add(
                        rule, "P1", "high", relative, line, title,
                        "Untrusted contribution context can reach repository or deployment privileges.",
                        "Use read-only defaults and separate untrusted testing from narrowly scoped trusted jobs.",
                        "Workflow token permissions and trigger trust boundaries pass review.",
                    )
            workflow_lines = text.splitlines()
            for index, line_text in enumerate(workflow_lines):
                if not re.search(r"^\s*run:\s*[|>]?", line_text):
                    continue
                block = "\n".join(workflow_lines[index : index + 14])
                if re.search(r"\$\{\{\s*github\.event\.(?:issue|pull_request|discussion|comment|head_commit)", block):
                    self.add(
                        "workflow-untrusted-shell-interpolation", "P1", "medium", relative,
                        index + 1,
                        "Untrusted event data may be interpolated into a shell step",
                        "Crafted event text can alter commands in a privileged workflow.",
                        "Pass untrusted values through environment variables and quote them; reduce token privilege.",
                        "A hostile-string workflow fixture cannot alter the executed command.",
                    )
                    break

    def scan_deploy_and_runtime(self) -> None:
        service_files = [p for p in self.files if p.endswith(".service")]
        for relative in service_files:
            text = safe_text(self.checkout.root, relative)
            service = text.split("[Service]", 1)[1] if "[Service]" in text else text
            account = re.search(r"(?mi)^User\s*=\s*(\S+)", service)
            dynamic = re.search(r"(?mi)^DynamicUser\s*=\s*yes\s*$", service)
            if not dynamic and (not account or account.group(1).lower() == "root"):
                maintenance = bool(re.search(r"backup|restore|migration", relative, re.I))
                self.add(
                    "systemd-root-maintenance" if maintenance else "systemd-root-service",
                    "P2" if maintenance else "P1", "high", relative,
                    first_line(service, r"(?mi)^User\s*=") if account else None,
                    "Systemd maintenance job requires root review" if maintenance else "Systemd application defaults to or declares root",
                    "A maintenance script compromise can reach broad host data." if maintenance else "Application compromise can become full host, secret, log, and backup compromise.",
                    "Use a narrow backup identity/capabilities where feasible and document required reads." if maintenance else "Run under a dedicated non-root account with explicit filesystem access.",
                    "The job reads only required paths and cannot change protected remote history." if maintenance else "systemctl show reports a non-root account and the application smoke test passes.",
                )
            missing = [token for token in ("NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome") if token not in service]
            if len(missing) >= 2:
                self.add(
                    "systemd-sandbox-gap", "P2", "high", relative, None,
                    "Systemd sandbox omits multiple baseline restrictions",
                    "A process exploit retains unnecessary host filesystem or kernel-facing access.",
                    "Add compatible sandbox controls and explicit writable paths in verified stages.",
                    "systemd-analyze security improves and database/upload/health tests pass.",
                    identity=",".join(missing),
                )

        dockerfiles = [p for p in self.files if Path(p).name.lower() in {"dockerfile", "containerfile"}]
        for relative in dockerfiles:
            text = safe_text(self.checkout.root, relative)
            accounts = re.findall(r"(?mi)^\s*USER\s+([^\s#]+)", text)
            if not accounts or accounts[-1].lower() in {"0", "root"}:
                self.add(
                    "docker-missing-nonroot-account", "P2", "high", relative,
                    first_line(text, r"(?mi)^\s*USER\s+"),
                    "Container runtime does not end on an explicit non-root account",
                    "Container escape or mounted-secret impact is larger than necessary.",
                    "Set a numeric non-root runtime account and least-privilege filesystem ownership.",
                    "Runtime identity is non-root and the container health test passes.",
                )

        for relative in [p for p in self.files if re.search(r"(^|/)(deploy|scripts?)(/|[-_.])", p, re.I) and Path(p).suffix in TEXT_EXTENSIONS]:
            text = safe_text(self.checkout.root, relative)
            remote_deploy = re.search(r"rsync[\s\S]{0,1200}(?:\b[\w.-]+@[^:\s]+:|\$\{?[A-Z_]+\}?:/(?:opt|srv|var/www)|:/(?:opt|srv|var/www))", text)
            if remote_deploy and "--delete" in text and not re.search(r"--exclude(?:=|\s+)[\"']?\.env", text):
                self.add(
                    "rsync-delete-secret-gap", "P1", "high", relative,
                    first_line(text, r"rsync"),
                    "Destructive rsync lacks an environment-file exclusion",
                    "A deployment can overwrite or delete production secrets and local state.",
                    "Bake secret/state excludes into the wrapper and hash protected files before/after.",
                    "A dry-run shows no protected file mutation and post-deploy hashes match.",
                )

        for relative in [p for p in self.files if re.search(r"nginx|caddy", p, re.I) and Path(p).suffix in TEXT_EXTENSIONS]:
            text = safe_text(self.checkout.root, relative)
            if re.search(r"listen\s+80\b", text) and re.search(r"listen\s+443\b", text) and not re.search(r"return\s+30[178]\s+https://", text):
                self.add(
                    "http-login-redirect-review", "P1", "medium", relative,
                    first_line(text, r"listen\s+80\b"),
                    "HTTP and HTTPS appear combined without an explicit redirect",
                    "Login or session traffic may be served over plaintext HTTP.",
                    "Use a dedicated port-80 server that redirects to the identical HTTPS URL.",
                    "External HTTP login request returns only a redirect and never renders a form.",
                )

    def scan_backups(self) -> None:
        backup_files = [p for p in self.files if "backup" in p.lower() and is_runtime_control(p)]
        restore_files = [p for p in self.files if "restore" in p.lower() and is_runtime_control(p)]
        combined_backup = "\n".join(safe_text(self.checkout.root, p) for p in backup_files)
        combined_restore = "\n".join(safe_text(self.checkout.root, p) for p in restore_files)
        for relative in backup_files:
            text = safe_text(self.checkout.root, relative)
            destructive = re.search(r"\brclone\s+(sync|delete|purge|moveto)\b|\baws\s+s3\s+sync\b[^\n]*--delete", text)
            if destructive:
                self.add(
                    "backup-remote-destructive", "P1", "high", relative,
                    text.count("\n", 0, destructive.start()) + 1,
                    "Backup path can mirror or delete remote history",
                    "Compromised production credentials or local deletion can erase recovery copies.",
                    "Write unique immutable objects and move retention deletion to provider policy.",
                    "A locked disposable object cannot be overwritten or deleted by the production credential.",
                )
        if backup_files and not re.search(r"\b(rclone|restic|aws\s+s3|gsutil|scp|s3|r2|object.?storage)\b", combined_backup, re.I):
            self.add(
                "backup-offsite-unseen", "P2", "medium", backup_files[0], None,
                "Backup code shows no off-host destination",
                "Host or disk compromise may destroy production and every local copy together.",
                "Document and verify the off-host immutable layer or connect this job to it.",
                "Remote object age/hash and an isolated restore are verified.",
            )
        if backup_files and not restore_files:
            self.add(
                "backup-restore-proof-missing", "P2", "high", backup_files[0], None,
                "Backup exists without tracked restore verification",
                "A successful job may still produce unusable or incomplete recovery data.",
                "Add an isolated restore procedure and deterministic application-level sensor.",
                "Quarterly isolated restore meets RPO/RTO and starts the application.",
            )
        if backup_files and restore_files:
            real_restore = re.search(
                r"isolated|createdb|create\s+database|pg_restore[^\n]*(?:-d|--dbname)|psql[^\n]*(?:-f|<)|\.restore\b|application[^\n]*start|smoke",
                combined_restore,
                re.I,
            )
            integrity_only = re.search(r"gunzip\s+-t|pg_restore\s+--list|tar\s+-t|integrity", combined_restore, re.I)
            if integrity_only and not real_restore:
                self.add(
                    "backup-integrity-not-restore", "P2", "medium", restore_files[0], None,
                    "Restore check appears limited to archive integrity or listing",
                    "Readable structure does not prove data can be restored or the application can recover.",
                    "Restore into isolation and validate data, attachments, permissions, and startup.",
                    "An isolated recovery smoke test records snapshot, duration, and expected content.",
                )

    def scan_application_leads(self) -> None:
        candidates = [p for p in self.files if candidate_source(p)]
        if len(candidates) > 2500:
            candidates = sorted(candidates)[:2500]
            self.add(
                "source-scan-budget", "INFO", "high", "", None,
                "Source heuristic scan used a bounded file budget",
                "Low-signal files beyond the budget were not inspected by built-in heuristics.",
                "Use targeted Semgrep/CodeQL rules or repeated --repo scans for deeper coverage.",
                "A dedicated deep analysis covers the omitted paths.",
            )
        for relative in candidates:
            text = safe_text(self.checkout.root, relative)
            if not text:
                continue
            lower_path = relative.lower()
            if "rate" in lower_path and re.search(r"\bnew\s+Map(?:<|\()", text):
                self.add(
                    "rate-limit-in-memory", "P2", "medium", relative,
                    first_line(text, r"\bnew\s+Map(?:<|\()"),
                    "Security rate limiter appears process-local",
                    "Limits reset on restart and do not coordinate across instances.",
                    "Use durable shared account-plus-trusted-network counters and log decisions.",
                    "Limits survive restart and apply across two instances.",
                )
            if "x-forwarded-for" in text.lower() and re.search(r"x-forwarded-for[\s\S]{0,160}split\([^)]*\)[\s\S]{0,40}\[0\]", text, re.I):
                security_boundary = bool(re.search(r"auth|login|rate|license|session", lower_path))
                self.add(
                    "forwarded-header-first-value", "P1" if security_boundary else "P2", "medium", relative,
                    first_line(text, r"x-forwarded-for", re.I),
                    "Security logic may trust the first forwarded address",
                    "A client-supplied address can bypass rate limits or pollute audit identity.",
                    "Overwrite the header at the trusted edge and derive identity from the trusted hop.",
                    "Forged forwarding values do not change the effective limiter key.",
                )
            if re.search(r"searchParams\.get\([\"'](?:token|key|secret)[\"']\)|query\.(?:token|key|secret)\b", text):
                self.add(
                    "credential-in-query-parameter", "P2", "medium", relative,
                    first_line(text, r"searchParams\.get\([\"'](?:token|key|secret)|query\.(?:token|key|secret)"),
                    "Credential material is accepted from a URL query parameter",
                    "URLs leak through history, logs, analytics, screenshots, and referrers.",
                    "Use an Authorization header or secure cookie; redact all legacy query access.",
                    "Access logs and browser flows contain no bearer/session material in URLs.",
                )
            if not is_fixture_or_document(relative) and re.search(r"new\s+Bun\.CryptoHasher\([\"']sha256", text) and re.search(r"auth|token|sign|hmac", lower_path) and "createHmac" not in text:
                self.add(
                    "auth-generic-hash-review", "P1", "medium", relative,
                    first_line(text, r"new\s+Bun\.CryptoHasher"),
                    "Authentication code labels a general SHA-256 hash as a keyed authenticator",
                    "A construction can lack the security properties of a standard HMAC.",
                    "Use a reviewed HMAC/JWT library and domain-separated keys with expiry/revocation.",
                    "Known-answer, tamper, length, expiry, and rotation tests pass the standard primitive.",
                )
            if re.search(r"productionBrowserSourceMaps\s*:\s*true|sourceMap\s*:\s*true", text):
                self.add(
                    "production-source-maps", "P2", "medium", relative,
                    first_line(text, r"productionBrowserSourceMaps\s*:\s*true|sourceMap\s*:\s*true"),
                    "Production source maps appear enabled",
                    "Internal source, route, and dependency detail may be disclosed.",
                    "Disable public maps or serve them only to an authenticated error pipeline.",
                    "External map probes cannot retrieve production source.",
                )
            if "webhook" in lower_path and Path(relative).suffix.lower() in SOURCE_EXTENSIONS and not re.search(r"(^|/)(test|tests|fixture|fixtures)(/|$)", lower_path):
                if not re.search(r"signature|createHmac|timingSafeEqual|verifyWebhook|svix|x-line-signature|x-hub-signature", text, re.I):
                    self.add(
                        "webhook-signature-unseen", "P2", "low", relative, None,
                        "Webhook handler has no obvious signature-verification signal",
                        "Forged events may reach business logic if verification is absent elsewhere.",
                        "Trace the full ingress path and verify raw-body signature before parsing or side effects.",
                        "Missing, invalid, replayed, and oversized synthetic events are rejected.",
                    )
            if self.mode == "deep" and re.search(r"(?:export\s+)?async\s+function\s+GET\b[\s\S]{0,3000}\b(?:create|update|delete|advance|mark|send|insert|upsert)\w*\s*\(", text):
                self.add(
                    "get-side-effect-review", "P2", "low", relative,
                    first_line(text, r"(?:export\s+)?async\s+function\s+GET\b"),
                    "GET handler may call state-changing logic",
                    "Unauthenticated reads, crawlers, retries, or prefetch can mutate business state.",
                    "Trace the call and move every mutation to an authorized write method.",
                    "Before/after state counts remain unchanged for GET/HEAD.",
                )

    def run_static(self) -> list[Finding]:
        self.scan_tracked_artifacts()
        self.scan_repository_basics()
        self.scan_workflows()
        self.scan_deploy_and_runtime()
        self.scan_backups()
        self.scan_application_leads()
        return self.findings


def resolve_gitleaks() -> str | None:
    found = shutil.which("gitleaks")
    if found:
        return found
    for candidate in (Path.home() / ".local/bin/gitleaks", Path("/opt/homebrew/bin/gitleaks"), Path("/usr/local/bin/gitleaks")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def parse_gitleaks_report(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text("utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def gitleaks_scan(
    executable: str,
    config: Path,
    checkout: Checkout,
    scan: RepositoryScan,
    log_opts: str | None = None,
    file_path: Path | None = None,
    timeout: int = 180,
) -> None:
    with tempfile.NamedTemporaryFile(prefix="security-audit-gitleaks-", suffix=".json", delete=False) as handle:
        report_path = Path(handle.name)
    try:
        if file_path:
            command = [executable, "dir", str(file_path)]
        else:
            command = [executable, "git", str(checkout.root)]
            if log_opts:
                command.append(f"--log-opts={log_opts}")
        command.extend([
            "--config", str(config), "--redact=100", "--no-banner", "--no-color",
            "--report-format", "json", "--report-path", str(report_path), "--exit-code", "1",
            "--timeout", str(max(5, timeout - 5)),
        ])
        result = run(command, timeout=timeout)
        if result.returncode not in {0, 1}:
            raise ScanFailure(f"Gitleaks failed for {checkout.repo_id}")
        for item in parse_gitleaks_report(report_path):
            relative = str(item.get("File") or (file_path.name if file_path else "history"))
            try:
                if Path(relative).is_absolute():
                    relative = str(Path(relative).resolve().relative_to(checkout.root))
            except ValueError:
                relative = Path(relative).name
            rule_id = str(item.get("RuleID") or "secret")
            line_value = item.get("StartLine")
            line = int(line_value) if isinstance(line_value, (int, float)) else None
            scope = "working tree" if file_path else ("full history" if log_opts == "--all" else "new commit range")
            scan.add(
                "gitleaks-secret", "P0" if file_path else "P1", "high", relative, line,
                f"Gitleaks detected secret-shaped material in {scope}",
                "A credential may grant access beyond the repository and can persist in clones/history.",
                "Classify without copying it, revoke/rotate if real, remove from exposure, and add a regression rule.",
                "The redacted scan is clean and any revoked value fails at its real boundary.",
                identity=f"{rule_id}:{item.get('Commit', '')}",
            )
    finally:
        report_path.unlink(missing_ok=True)


def changed_paths(root: Path) -> list[Path]:
    names: set[str] = set()
    for arguments in [
        ("diff", "--name-only", "--diff-filter=ACMR", "HEAD"),
        ("ls-files", "--others", "--exclude-standard"),
    ]:
        try:
            names.update(line for line in git(root, *arguments).splitlines() if line)
        except ScanFailure:
            continue
    result: list[Path] = []
    for relative in sorted(names):
        path = (root / relative).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            continue
        if path.is_file() and path.stat().st_size <= 2_000_000:
            result.append(path)
    return result


def load_state(path: Path, enabled: bool) -> dict[str, Any]:
    if not enabled or not path.is_file():
        return {"version": 1, "repositories": {}, "fingerprints": {}}
    try:
        data = json.loads(path.read_text("utf-8"))
        return data if isinstance(data, dict) else {"version": 1, "repositories": {}, "fingerprints": {}}
    except (OSError, json.JSONDecodeError):
        return {"version": 1, "repositories": {}, "fingerprints": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", "utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def markdown_report(report: dict[str, Any]) -> str:
    inventory = report["inventory"]
    summary = report["summary"]
    lines = [
        "# Security audit report",
        "",
        f"Generated: {report['generated_at']}",
        f"Mode: {report['mode']}",
        f"Checkouts: {inventory['checkout_paths']}",
        f"Git histories: {inventory['git_histories']}",
        f"Scanned revisions: {inventory['scanned_revisions']}",
        f"Dirty worktrees: {inventory['dirty_worktrees']}",
        "",
        "## Summary",
        "",
    ]
    for severity in ("P0", "P1", "P2", "P3", "INFO"):
        lines.append(f"- {severity}: {summary['active_by_severity'].get(severity, 0)} active")
    lines.extend([
        f"- New active: {summary['new_active']}",
        f"- Suppressed: {summary['suppressed']}",
        "",
        "## Findings",
        "",
    ])
    active = [item for item in report["findings"] if item["status"] != "suppressed"]
    active.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["status"] != "new", item["repo"], item["path"], item["rule"]))
    if not active:
        lines.append("No active findings.")
    for item in active:
        location = item["path"] or "repository"
        if item["line"]:
            location += f":{item['line']}"
        lines.extend([
            f"### {item['severity']} {item['title']}",
            "",
            f"- Status: {item['status']}",
            f"- Confidence: {item['confidence']}",
            f"- Repository: {item['repo']}",
            f"- Location: {location}",
            f"- Rule: {item['rule']}",
            f"- Fingerprint: {item['fingerprint']}",
            f"- Impact: {item['impact']}",
            f"- Remediation: {item['remediation']}",
            f"- Verification: {item['sensor']}",
            "",
        ])
    lines.extend([
        "## Coverage",
        "",
    ])
    for name, value in sorted(report["tools"].items()):
        lines.append(f"- {name}: {value}")
    lines.append("")
    lines.append("Static heuristics are review leads. Confirm impact with an authorized deterministic sensor.")
    lines.append("")
    return "\n".join(lines)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only repository fleet security audit")
    parser.add_argument("mode", choices=["daily", "deep"], nargs="?", default="daily")
    parser.add_argument("--repo", action="append", default=[], help="Explicit repository path; repeatable")
    parser.add_argument("--owner", action="append", default=[], help="Filter discovered repository owner; repeatable")
    parser.add_argument("--output-dir", help="Report directory; a timestamped directory is created by default")
    parser.add_argument("--state", help="State JSON path")
    parser.add_argument("--no-state", action="store_true", help="Do not read or update state")
    parser.add_argument("--no-gitleaks", action="store_true", help="Skip Gitleaks integration")
    parser.add_argument("--require-gitleaks", action="store_true", help="Fail when Gitleaks is missing or errors")
    parser.add_argument("--fail-on", choices=["P0", "P1", "P2", "P3"], help="Return 1 for active severity at or above threshold")
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    now = dt.datetime.now(dt.timezone.utc).astimezone()
    state_base = Path.home() / ".local/state/security-audit"
    state_path = Path(args.state).expanduser() if args.state else state_base / "state.json"
    output_dir = Path(args.output_dir).expanduser() if args.output_dir else state_base / "reports" / now.strftime("%Y%m%d-%H%M%S")
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    state = load_state(state_path, not args.no_state)
    prior_fingerprints = state.get("fingerprints", {}) if isinstance(state.get("fingerprints"), dict) else {}
    prior = {"fingerprints": prior_fingerprints}
    checkouts, inventory = discover(args.repo, args.owner)
    if not checkouts:
        raise ScanFailure("No Git repositories discovered")

    all_findings: list[Finding] = []
    scans: list[RepositoryScan] = []
    for checkout in checkouts:
        scan = RepositoryScan(checkout, args.mode, prior)
        all_findings.extend(scan.run_static())
        scans.append(scan)

    gitleaks = None if args.no_gitleaks else resolve_gitleaks()
    tools = {
        "gitleaks": "disabled" if args.no_gitleaks else ("available" if gitleaks else "missing"),
        "osv-scanner": "available" if shutil.which("osv-scanner") else "missing",
        "scorecard": "available" if shutil.which("scorecard") else "missing",
        "semgrep": "available" if shutil.which("semgrep") else "missing",
        "trivy": "available" if shutil.which("trivy") else "missing",
    }
    if args.require_gitleaks and not gitleaks:
        raise ScanFailure("Gitleaks is required but unavailable")

    config = Path(__file__).with_name("gitleaks.toml")
    history_scanned: set[str] = set()
    if gitleaks:
        for scan in scans:
            checkout = scan.checkout
            history_key = stable_hash(str(checkout.common_dir))
            try:
                if args.mode == "deep" and history_key not in history_scanned:
                    gitleaks_scan(gitleaks, config, checkout, scan, log_opts="--all", timeout=300)
                    history_scanned.add(history_key)
                    state.setdefault("repositories", {}).setdefault(history_key, {})["deep_head"] = checkout.head
                elif args.mode == "daily" and history_key not in history_scanned:
                    previous_head = state.get("repositories", {}).get(history_key, {}).get("head")
                    log_opts = "-1"
                    if isinstance(previous_head, str) and previous_head != checkout.head:
                        ancestor = run(["git", "-C", str(checkout.root), "merge-base", "--is-ancestor", previous_head, checkout.head])
                        if ancestor.returncode == 0:
                            log_opts = f"{previous_head}..{checkout.head}"
                    if previous_head != checkout.head:
                        gitleaks_scan(gitleaks, config, checkout, scan, log_opts=log_opts, timeout=180)
                    history_scanned.add(history_key)
                dirty_paths = changed_paths(checkout.root)
                for path in dirty_paths[:50]:
                    gitleaks_scan(gitleaks, config, checkout, scan, file_path=path, timeout=30)
                if len(dirty_paths) > 50:
                    scan.add(
                        "dirty-secret-scan-budget", "P2", "high", "", None,
                        "Dirty-file secret scan exceeded the 50-file budget",
                        "Changed material beyond the budget was not checked by Gitleaks.",
                        "Run a targeted deep scan before committing or deploying.",
                        "Gitleaks covers every changed and untracked file.",
                    )
            except (ScanFailure, subprocess.TimeoutExpired):
                if args.require_gitleaks:
                    raise ScanFailure(f"Gitleaks failed for {checkout.repo_id}")
                scan.add(
                    "gitleaks-coverage-error", "INFO", "high", "", None,
                    "Gitleaks coverage failed for this revision",
                    "Secret detection is incomplete for this run.",
                    "Fix the scanner/tool error and re-run with --require-gitleaks.",
                    "Gitleaks exits successfully with a redacted report.",
                )
        all_findings = [finding for scan in scans for finding in scan.findings]
    elif not args.no_gitleaks:
        first = scans[0]
        first.add(
            "gitleaks-missing", "INFO", "high", "", None,
            "Gitleaks is unavailable",
            "Vendor and ecosystem-specific secret detection was not executed.",
            "Install a verified Gitleaks release and re-run deep mode.",
            "--require-gitleaks completes without coverage errors.",
        )
        all_findings = [finding for scan in scans for finding in scan.findings]

    if args.mode == "daily":
        deep_histories = {
            key for key, value in state.get("repositories", {}).items()
            if isinstance(value, dict) and value.get("deep_head")
        }
        due = [scan for scan in scans if stable_hash(str(scan.checkout.common_dir)) not in deep_histories]
        if due:
            scans[0].add(
                "deep-secret-baseline-due", "INFO", "high", "", None,
                f"Full-history secret baseline is due for {len({str(item.checkout.common_dir) for item in due})} Git histories",
                "Daily incremental scans cannot rule out older committed credentials.",
                "Run deep mode after scheduling the expected scan time.",
                "Deep mode records a successful full-history Gitleaks head for every history.",
                identity=str(len({str(item.checkout.common_dir) for item in due})),
            )
            all_findings = [finding for scan in scans for finding in scan.findings]

    deduped: dict[str, Finding] = {}
    for finding in all_findings:
        current = deduped.get(finding.fingerprint)
        if not current:
            deduped[finding.fingerprint] = finding
        else:
            current.worktrees = sorted(set(current.worktrees + finding.worktrees))
            if SEVERITY_RANK[finding.severity] < SEVERITY_RANK[current.severity]:
                current.severity = finding.severity
    findings = list(deduped.values())
    active = [finding for finding in findings if finding.status != "suppressed"]
    active_by_severity = {severity: sum(1 for finding in active if finding.severity == severity) for severity in SEVERITY_RANK}
    summary = {
        "active_by_severity": active_by_severity,
        "new_active": sum(1 for finding in active if finding.status in {"new", "expired-suppression"}),
        "suppressed": sum(1 for finding in findings if finding.status == "suppressed"),
        "total": len(findings),
    }
    report = {
        "schema_version": 1,
        "generated_at": now.isoformat(),
        "mode": args.mode,
        "inventory": inventory,
        "summary": summary,
        "tools": tools,
        "findings": [asdict(finding) for finding in findings],
    }
    (output_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", "utf-8")
    (output_dir / "report.md").write_text(markdown_report(report), "utf-8")
    os.chmod(output_dir / "report.json", 0o600)
    os.chmod(output_dir / "report.md", 0o600)

    if not args.no_state:
        repositories = state.setdefault("repositories", {})
        for checkout in checkouts:
            key = stable_hash(str(checkout.common_dir))
            repositories.setdefault(key, {})["head"] = checkout.head
            repositories[key]["repo"] = checkout.repo_id
        state["fingerprints"] = {
            finding.fingerprint: {
                "first_seen": prior_fingerprints.get(finding.fingerprint, {}).get("first_seen", now.isoformat()),
                "last_seen": now.isoformat(),
                "rule": finding.rule,
                "repo": finding.repo,
            }
            for finding in findings
        }
        state["version"] = 1
        save_state(state_path, state)

    print(f"report_json={output_dir / 'report.json'}")
    print(f"report_markdown={output_dir / 'report.md'}")
    print(f"checkouts={inventory['checkout_paths']} histories={inventory['git_histories']} revisions={inventory['scanned_revisions']}")
    print(" ".join(f"{severity}={active_by_severity[severity]}" for severity in ("P0", "P1", "P2", "P3", "INFO")))

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[finding.severity] <= threshold for finding in active):
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ScanFailure, subprocess.TimeoutExpired) as error:
        print(f"security-audit error: {error}", file=sys.stderr)
        raise SystemExit(2)
