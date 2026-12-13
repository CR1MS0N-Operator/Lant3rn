# Lantern (ACLGuard) threat model

This is the repository-level threat model for the current **C v2.0.0 "Purple"** baseline. The Lantern Go rewrite is planned; planned controls are marked as such and are not claimed here.

Accepted risks: **none**. Scope limitations are listed so reviewers do not over-trust the tool; they are not acceptance of exploitable implementation weaknesses.

## System overview and trust boundaries

ACLGuard is a read-only LDAP client. An operator runs the CLI on a controlled host, supplies a bind DN and password through the environment, and receives a directory risk assessment in terminal output or JSON/CSV exports.

| Component | Code | Trust boundary |
| --- | --- | --- |
| CLI and command parsing | `src/main.c` | Operator-controlled arguments enter the process |
| Configuration loader | `src/config.c`, `.env.example` | Environment variables carry credentials and connection settings |
| LDAP client and parser | `src/ldap.c` | Network data and a possibly malicious or compromised directory enter the process |
| Risk analysis | `src/ldap.c`, `src/ldap_insights.c` | Directory-controlled strings become findings and scores |
| Terminal and export output | `src/main.c`, `src/export.c`, `src/term_escape.c` | Sensitive directory data leaves the process for the terminal or filesystem |
| Mock/demo layer | `src/mock.c`, `data/mock/`, `scripts/` | Synthetic fixtures are trusted demonstration input, not live evidence |
| CI and security scanning | `.github/workflows/`, `.security/secscan.json` | Third-party actions and reusable workflows run with the repository token |

The important boundaries are the network path to the LDAP server, the parser boundary for server-controlled data, the filesystem boundary for exports, the terminal boundary for rendered text, and the CI supply-chain boundary.

## Assets

- Bind credentials, especially `ACLGUARD_BIND_PW`
- Directory intelligence: usernames, DNs, group membership, SPNs, privilege indicators and risk output
- Integrity of the audit result: a partial or manipulated result must not be presented as complete
- The operator host running the CLI
- CI repository contents and the `GITHUB_TOKEN` used by workflows
- The availability of the operator host and target directory (in scope for robustness, not a guarantee against a directory-level denial of service)

## Attacker profiles

- A network attacker who can observe or modify traffic between the CLI and the directory
- A malicious or compromised LDAP server returning malformed, hostile or incomplete responses
- A local unprivileged user on the operator host attempting to read exports or interfere with output paths
- A malicious contributor attempting supply-chain or workflow-token abuse through a pull request
- A credential thief who gains access to shell history, process lists, repositories, exports or published evidence

## Attack surface

| Surface | Exposure | Primary controls |
| --- | --- | --- |
| LDAP network connection | Remote network server | LDAPS or mandatory StartTLS, certificate and hostname verification, TLS 1.2 minimum, read-only operations |
| LDAP response parser | Server-controlled BER values, DNs, group names and object SIDs | LDAPv3 parsing through libldap, bounded copies, fail-closed pagination and ranged-member retrieval |
| Environment configuration | Local process environment | No password argument on the command line; no config-file secret loader in the C baseline |
| Terminal output | Directory-controlled text rendered by the operator terminal | Control-character escaping in human-readable output |
| JSON/CSV exports | Sensitive files in the operator filesystem | Owner-only permissions, symlink refusal where supported, CSV formula escaping |
| GitHub Actions | Pull requests and pushes execute workflows | Full-commit pins, least-privilege token permissions, deterministic secscan gate |
| System dependencies | OpenLDAP, JSON-C, compiler and OS packages | Distribution patching; no bundled or vendored dependency copies |

## Security invariants

### Transport security (CWE-319, CWE-295)

A simple bind must never be sent over a cleartext network connection. `ldaps://` uses implicit TLS. `ldap://` is accepted only because `src/ldap.c` upgrades it with StartTLS before binding; if StartTLS, certificate verification, hostname verification or the TLS 1.2 minimum cannot be established, the audit fails before credentials are sent. `ldapi://` is permitted only because it is local IPC rather than a network transport. Mixed-transport failover URI lists are rejected.

Certificate verification is mandatory. ACLGuard does not provide an insecure bypass. A private enterprise CA can be supplied with `ACLGUARD_LDAP_TLS_CA_FILE`; otherwise the OpenLDAP and system trust configuration applies.

### Credential handling (CWE-798, CWE-522)

Bind secrets come only from the environment. They must not appear in command-line arguments, shell history, source control, documentation examples or log messages. `.env.example` contains placeholders only. Operators use a dedicated read-only account rather than a Domain Admin or personal account.

### Read-only directory access

The client issues bind, search and paging operations only. It must not add, modify, delete or rename directory objects. Findings are review evidence, not automated remediation.

### Complete audit evidence

A partial directory result is not a clean audit. LDAP search errors, size/time/administrative limits, invalid paged-results responses and incomplete ranged `memberOf` retrieval are fatal. Referrals are not silently followed; skipped references are disclosed as a warning.

### Memory and parser safety (CWE-120, CWE-125)

Server-controlled values are copied with explicit lengths and bounded operations. C code builds cleanly with `gcc -Wall -Wextra -pedantic`; CI also builds with ASan/UBSan instrumentation. New unbounded string operations (`strcpy`, `strcat`, `sprintf`, `gets`) are prohibited.

### Output and export protection (CWE-116, CWE-1236, CWE-732)

Human-readable output escapes control characters before printing directory-derived or external-alert values. JSON output remains exact machine-readable data. CSV output quotes fields and neutralizes spreadsheet formulas. Legacy JSON/CSV exports are sensitive directory intelligence; they are written owner-only and opened without following a symlink on platforms supporting `O_NOFOLLOW`. Operators still store, share and delete exports under the engagement's data-retention rules.

### CI and supply-chain integrity (CWE-494, CWE-250)

GitHub Actions and reusable workflows are pinned to full commit SHAs. Workflow tokens receive the narrowest permissions required; the security scan needs only `contents: read`. `pull_request_target` and write-all tokens are prohibited unless a reviewed design proves they are necessary.

## Current gaps and scope limitations

- Authentication is simple bind inside TLS. GSSAPI/SASL remains planned for the Lantern rewrite.
- The current analyzer evaluates direct `memberOf` values and privileged primary-group RIDs. It does not resolve nested groups, raw DACLs/ACEs, effective permissions, trusts or cross-domain paths.
- Group-name keyword heuristics are review leads, not proof of exploitability.
- JSON output intentionally preserves exact directory strings; consumers must handle it as untrusted data.
- The mock fixtures are synthetic and validate CLI behavior only. They do not validate LDAP security or detection accuracy.
- Legacy export flags are deprecated and currently accept no filename argument in the working CLI.

These are capability and assurance limits. They must be stated in output interpretation, but they are not accepted transport, credential or memory-safety risks.

## Deterministic scan policy

Lant3rn uses the estate `secscan` binary in `.github/workflows/security-scan.yml` with `.security/secscan.json`. The scan fails on low severity and carries no accepted-risk baseline. Inline suppressions are allowed only for false positives and must state why the matched text is safe; the current LDAP transport suppression is valid only while StartTLS remains mandatory before binding.

A finding remains open until its fix is merged or the owner explicitly accepts the risk in a baseline entry. There are no accepted-risk entries today.
