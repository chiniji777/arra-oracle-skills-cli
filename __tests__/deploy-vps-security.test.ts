import { describe, expect, it } from "bun:test";
import { readFileSync, statSync } from "fs";
import { join } from "path";

const skillDir = join(process.cwd(), "src/skills/deploy-vps");
const read = (relativePath: string) => readFileSync(join(skillDir, relativePath), "utf8");

describe("deploy-vps security gates", () => {
  it("keeps host, application, and recovery gates mandatory", () => {
    const skill = read("SKILL.md");
    const baseline = read("references/security-baseline.md");

    for (const requiredText of [
      "Private management plane",
      "Immutable offsite backup",
      "Application security gate",
      "Final deterministic verify",
      "object-level authorization",
      "GET side-effect-free",
    ]) {
      expect(skill).toContain(requiredText);
    }

    for (const requiredText of [
      "Default-deny every route",
      "X-Forwarded-For",
      "Revoke active sessions",
      "bucket lock/immutable retention",
      "Safe penetration-test matrix",
    ]) {
      expect(baseline).toContain(requiredText);
    }
  });

  it("never mirrors or deletes protected remote backup history", () => {
    for (const scriptName of [
      "backup-postgres.sh",
      "backup-sqlite.sh",
      "backup-files.sh",
    ]) {
      const script = read(`scripts/${scriptName}`);
      expect(script).toContain("rclone copyto");
      expect(script).toContain("last-offsite-backup-");
      expect(script).not.toContain("rclone sync");
      expect(script).not.toContain("rclone delete");
    }
  });

  it("blocks root applications, broad secrets, stale recovery, and weak web runtime", () => {
    const hostVerify = read("scripts/verify.sh");
    const appVerify = read("scripts/verify-app.sh");

    for (const requiredText of [
      "direct root SSH disabled",
      "no public SSH rule",
      "no /opt application service runs as root",
      "no broadly readable secret files",
      "bucket lock verification marker",
      "recent isolated restore drill",
    ]) {
      expect(hostVerify).toContain(requiredText);
    }

    for (const requiredText of [
      "dedicated non-root service account",
      "NoNewPrivileges=yes",
      "application binds loopback only",
      "HTTP redirects to HTTPS",
      "HSTS present",
      "no high production npm advisory",
    ]) {
      expect(appVerify).toContain(requiredText);
    }
  });

  it("ships every shell sensor as executable", () => {
    for (const scriptName of [
      "audit.sh",
      "harden.sh",
      "verify.sh",
      "verify-app.sh",
      "backup-postgres.sh",
      "backup-sqlite.sh",
      "backup-files.sh",
    ]) {
      expect(statSync(join(skillDir, "scripts", scriptName)).mode & 0o100).not.toBe(0);
    }
  });
});
