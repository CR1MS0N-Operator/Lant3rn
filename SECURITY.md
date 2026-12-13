# Security Policy

## Scope

Lantern (ACLGuard) is a **read-only** Active Directory permission auditor. It queries AD over LDAP, analyzes permission assignments, and reports findings. It does not:

- modify permissions, objects, or configuration
- create or delete AD objects
- exploit vulnerabilities
- authenticate beyond the initial bind

The tool surfaces misconfigurations; it does not weaponize them. Use it only on systems you own or have explicit authorization to assess.

## Supported versions

| Version | Status |
|---------|--------|
| C v2.0.0 "Purple" (current baseline) | Supported |
| v1.0 | Archived (see README_v1.0.md) |

## Reporting a vulnerability

- **Do not open a public GitHub issue** for security findings.
- Report privately through **Security > Report a vulnerability** on [CR1MS0N-Operator/Lant3rn](https://github.com/CR1MS0N-Operator/Lant3rn/security/advisories/new).
- Include the affected version and commit, reproduction steps (redacted of real credentials and domain names), impact assessment, and suggested remediation.
- Maintainers will acknowledge within 7 days and coordinate a fix before any public disclosure.
- If you find a vulnerability while using the tool against an authorized target, include the engagement context; findings are handled under the same confidentiality as the engagement.

## Credential and transport handling

- The C baseline accepts credentials **only via environment variables** (`ACLGUARD_LDAP_URI`, `ACLGUARD_BIND_DN`, `ACLGUARD_BIND_PW`, `ACLGUARD_BASE_DN`). A `0600` config file is planned in the Go rewrite, not implemented today.
- Never put credentials on the command line — they are visible in process listings and shell history.
- Never commit credentials or real configs. `.gitignore` excludes `.env`, `config.cfg`, the specific legacy files `config.env`, `config_local.env`, `config_ubuntu.env` and `config_ad.env`, and `*.csv`/`*.json` outputs; it does not exclude every `config_*.env` name. Do not rely on ignore rules as the control that keeps secrets out of git. Use `.env.example` as the template only.
- Prefer `ldaps://` on port 636. An `ldap://` URI is accepted only because the C baseline upgrades the connection with **mandatory StartTLS before binding**; if TLS cannot be established, the audit fails rather than sending the password. `ldapi://` is local IPC, not network transport.
- TLS certificate and hostname verification are mandatory, with TLS 1.2 as the minimum protocol version. ACLGuard has no insecure skip-verification option. For a private enterprise CA, set `ACLGUARD_LDAP_TLS_CA_FILE` to a PEM file containing that CA, or configure the CA in the system/OpenLDAP trust store.
- Use a host name that matches the directory certificate. Connecting by IP address normally fails certificate hostname verification unless the certificate has a matching IP SAN.

## Engagement data boundary

- Scan output (JSON/CSV exports today, plus graph exports in the planned Lantern target) contains real directory data: usernames, group memberships, DNs, permission flags. Treat it as **sensitive AD intelligence**, not generic tool output.
- Legacy JSON/CSV exports are written owner-only and opened without following symlinks where the platform supports that protection. Still store exports under the engagement's data boundary; file permissions are not a retention or authorization policy.
- Do not upload findings to public services, sample repos, or issue trackers unless anonymized (replace DNs, usernames, and domain names with placeholders).
- Delete or archive exports when the engagement ends per its retention policy.
- `--mock` mode uses bundled synthetic fixtures (`data/mock/`) and is the safe default for demos, CI, and documentation.

## Recommended operational posture

- Use a dedicated, read-only bind account with least privilege — not a Domain Admin account.
- Scope base DNs to the smallest subtree the assessment needs.
- Run scans from a controlled host (see [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for lab topology) and keep the binary's provenance (build from source, checksummed).
- Treat incomplete LDAP results as audit failures. Do not use partial output for risk acceptance decisions.

## Dependency and supply chain

- The C baseline links `libldap`/`liblber` (system OpenLDAP) and `libjson-c` — keep these patched from your distribution.
- The Go rewrite is stdlib-first with one planned external dependency (`go-ldap/ldap/v3`); pin versions and review dependency diffs in PRs.
- GitHub Actions and reusable workflows are pinned to full commit SHAs. The deterministic security scan workflow is documented in [docs/SECURITY_SCANNING.md](docs/SECURITY_SCANNING.md).
- Build from source; do not trust prebuilt binaries from unverified channels.

## Threat model

The repository threat model, security invariants and current scope limitations are maintained in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Accepted risks: none.
