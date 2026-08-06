import { describe, expect, it } from "bun:test";
import { readFileSync } from "fs";
import { join } from "path";

const skillDir = join(process.cwd(), "src/skills/security-audit");
const read = (relativePath: string) => readFileSync(join(skillDir, relativePath), "utf8");

describe("security-audit skill", () => {
  it("keeps daily, deep, application, host, cloud, and recovery coverage explicit", () => {
    const skill = read("SKILL.md");
    const catalog = read("references/control-catalog.md");
    const lessons = read("references/internal-lessons.md");

    for (const requiredText of [
      "Daily repository scan",
      "ERP and application controls",
      "VPS and runtime",
      "Cloud and IAM",
      "Backup and ransomware resilience",
      "safe authorized penetration-test",
    ]) {
      expect(skill).toContain(requiredText);
    }
    for (const requiredText of [
      "full 40-character commit SHA",
      "object-level authorization",
      "Production credentials cannot overwrite/delete history",
      "Restore into an isolated",
      "CISA KEV",
    ]) {
      expect(catalog).toContain(requiredText);
    }
    expect(lessons).toContain("160 local checkout paths");
    expect(lessons).toContain("116 unique Git common directories");
    expect(lessons).toContain("95 unique histories");
  });

  it("passes isolated scanner regressions", () => {
    const result = Bun.spawnSync({
      cmd: ["python3", join(skillDir, "scripts/test_security_audit.py")],
      cwd: process.cwd(),
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(result.exitCode, result.stderr.toString()).toBe(0);
  });

  it("never broadly allowlists tests or fixtures in the secret scanner", () => {
    const config = read("scripts/gitleaks.toml");
    expect(config).not.toContain("tests?/");
    expect(config).not.toContain("fixtures?/");
    expect(config).toContain("telegram-bot-token");
    expect(config).toContain("generic-password-assignment");
  });
});
