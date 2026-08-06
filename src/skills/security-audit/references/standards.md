# Primary standards and tools

## Contents

1. Program structure
2. Application and API
3. Ransomware and recovery
4. Software supply chain
5. Cloud and host references
6. Version review rule

## 1. Program structure

- NIST Cybersecurity Framework 2.0 organizes outcomes under Govern, Identify, Protect, Detect, Respond, and Recover. Use it to ensure daily scanning is not mistaken for a complete security program: <https://www.nist.gov/cyberframework>
- NIST CSF 2.0 publication and profiles: <https://www.nist.gov/publications/nist-cybersecurity-framework-csf-20>
- CIS Critical Security Controls v8.1 provides prioritized safeguards and current NIST CSF 2.0 mappings: <https://www.cisecurity.org/controls/v8-1>

## 2. Application and API

- OWASP ASVS 5.0.0 is the stable application-security verification standard. Select the required assurance level and record requirement identifiers for formal reviews: <https://owasp.org/www-project-application-security-verification-standard/>
- OWASP API Security Top 10 2023 covers object/function/property authorization, authentication, resource consumption, sensitive business flows, SSRF, configuration, inventory, and unsafe third-party APIs: <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>
- Broken object-level authorization must be tested at every function that accepts a client-controlled object identifier: <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
- OWASP Web Security Testing Guide supplies test procedures; adapt them to the explicit authorized boundary: <https://owasp.org/www-project-web-security-testing-guide/>

## 3. Ransomware and recovery

- CISA StopRansomware Guide requires offline or immutable encrypted backups, regular recovery exercises, least privilege, MFA, asset inventory, logging, and incident response: <https://www.cisa.gov/stopransomware/ransomware-guide>
- CISA Known Exploited Vulnerabilities Catalog is the priority input for internet-facing patch decisions: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- NIST Ransomware Risk Management CSF profile connects prevention and recovery outcomes: <https://www.nccoe.nist.gov/publication/1800-25/VolA/index.html>

## 4. Software supply chain

- GitHub Actions secure-use guidance says a full-length commit SHA is the only immutable action reference and recommends least-privilege workflow tokens: <https://docs.github.com/en/actions/reference/security/secure-use>
- OpenSSF Scorecard provides repository security heuristics but explicitly is not a definitive one-size-fits-all verdict: <https://github.com/ossf/scorecard>
- OSV-Scanner supports multi-ecosystem lockfiles, call analysis, containers, and offline databases. Audit mode must not invoke its risky automated fix path: <https://github.com/google/osv-scanner>
- SLSA defines incremental supply-chain integrity levels and provenance: <https://slsa.dev/spec/v1.1/>
- NIST Secure Software Development Framework SP 800-218 covers prepare, protect, produce, and respond practices: <https://csrc.nist.gov/publications/detail/sp/800-218/final>

## 5. Cloud and host references

- Cloudflare R2 bucket locks prevent deletion or overwrite during retention and are required for the R2 immutable-backup design: <https://developers.cloudflare.com/r2/buckets/bucket-locks/>
- Tailscale SSH and access controls support a private management plane; test ACL and recovery paths before closing public SSH: <https://tailscale.com/kb/1193/tailscale-ssh>
- systemd service sandboxing can be measured with `systemd-analyze security`; a score is a lead, not application-level proof: <https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html>
- Ubuntu unattended security updates: <https://documentation.ubuntu.com/server/how-to/software/automatic-updates/>

## 6. Version review rule

Review these primary URLs before changing a control baseline because versions, command syntax, and threat guidance change. Record the access date and the exact standard/tool version in formal reports. Do not copy a compliance claim from this reference without mapping it to system evidence.
