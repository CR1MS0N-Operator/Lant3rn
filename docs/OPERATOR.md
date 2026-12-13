# Operator runbook

End-to-end procedure for evaluating or operating **ACLGuard C v2.0.0 “Purple”** safely. This runbook separates offline validation from live directory evidence collection. It is written for authorized lab and assessment use only.

## Safety boundary

ACLGuard is read-only: it binds, searches, reads attributes, and writes local reports. It does not modify directory objects or permissions. That does not make live output harmless. Results contain usernames, DNs, group membership, permission indicators, and service-account exposure evidence.

Before a live run:

- Confirm written authorization for the target directory and network segment.
- Use a dedicated least-privilege read-only bind account, never a Domain Admin account.
- Scope `ACLGUARD_BASE_DN` to the smallest subtree needed.
- Treat bind credentials and exports as sensitive engagement material.
- Read [SECURITY.md](../SECURITY.md). Prefer `ldaps://`; an `ldap://` URI is upgraded with mandatory StartTLS before binding. Certificate and hostname verification and the TLS 1.2 minimum are enforced before the password is sent; fix certificate trust rather than bypassing verification.

## Operator workflow

```mermaid
flowchart TD
    A[Authorize scope<br/>domain, base DN, account, data boundary] --> B[Build from source<br/>make clean && make]
    B --> C[Validate offline<br/>mock demo + make test]
    C --> D{Evidence acceptable?}
    D -- no --> C1[Stop: inspect build/test failure]
    D -- yes --> E[Configure live environment<br/>URI, bind DN, base DN, prompted password]
    E --> F[Run live smoke<br/>tests/ldap_smoke_test.sh]
    F --> G{LDAP evidence complete?}
    G -- no --> G1[Stop: fix access, scope, paging, or ranged retrieval]
    G -- yes --> H[Collect scan outputs<br/>subcommand JSON preferred]
    H --> I[Triage findings manually<br/>verify group rights in directory]
    I --> J[Store or delete evidence<br/>per engagement retention]
```

## 1. Build and validate offline

Install the C build dependencies from the [usage guide](USAGE.md#build), then:

```bash
cd /path/to/Lant3rn
make clean && make
./aclguard --version
./scripts/demo_mock.sh
```

Expected version output:

```text
ACLGuard v2.0.0 "Purple"
```

The demo must print mock status, recent alerts, a Kerberoasting correlation, incident analysis, metrics, and JSON samples. It uses only `data/mock/` and requires no network or credentials.

Run the full local verification suite:

```bash
make test
```

Expected result:

- CSV export regression passes.
- LDAP-insights regression passes.
- terminal escape regression passes.
- `memberOf` parsing and ranged-retrieval regression passes.
- group classification checks pass.
- LDAP transport regression checks pass.
- mock smoke test passes.
- live LDAP smoke test skips with exit `0` when live credentials are absent.

The offline smoke test invokes `scripts/simulate_kerberoasting.py`. The simulation is deterministic but rewrites `data/mock/alerts.json` and `data/mock/status.json`; inspect `git diff -- data/mock/` before committing anything.

## 2. Understand what mock mode does and does not prove

Mock mode is a fixture viewer. It proves that the binary built, the subcommands dispatch, fixture JSON parses, and the presentation paths emit output. It does not prove that LDAP collection, group analysis, risk scoring, or detection logic works against a real directory.

Use mock mode for demos, documentation, and offline smoke tests. Use live lab evidence for collection and analysis validation.

## 3. Prepare an authorized live target

For a disposable Active Directory target, follow [GOAD_LAB.md](GOAD_LAB.md). Whatever directory you use, collect these facts before touching credentials:

| Fact | Example placeholder | Confirm with |
| --- | --- | --- |
| Directory URI | `ldaps://ad.lab.example:636` | Network/firewall and directory service configuration |
| Base DN | `DC=lab,DC=example` | `(Get-ADDomain).DistinguishedName` on AD or directory administrator |
| Bind DN | `CN=AuditReader,CN=Users,DC=lab,DC=example` | Directory administrator |
| Account authorization | read-only audit account approved for scope | Engagement owner |

Do not reuse personal, administrator, or scenario credentials. Do not publish real values.

## 4. Configure credentials without shell history exposure

Use a prompt rather than embedding the password in a command:

```bash
export ACLGUARD_LDAP_URI="ldaps://ad.lab.example:636"
export ACLGUARD_BIND_DN="CN=AuditReader,CN=Users,DC=lab,DC=example"
export ACLGUARD_BASE_DN="DC=lab,DC=example"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW
```

When finished, remove the password from the environment:

```bash
unset ACLGUARD_BIND_PW
```

If the directory uses a private enterprise CA, also export `ACLGUARD_LDAP_TLS_CA_FILE` with the PEM path before running. The C baseline has no config-file loader. `.env.example` is a template, not a safe place for real secrets.

## 5. Run the live smoke test

```bash
./tests/ldap_smoke_test.sh
```

This script rebuilds and then checks live JSON/text output for `status`, `alerts --recent`, `correlate --attack kerberoasting`, `analyze --incident latest`, and `metrics --throughput`. A failure is a stop condition: do not treat partial output as a successful audit.

A skip means the environment was incomplete. It does not validate anything.

## 6. Collect evidence

Prefer subcommand JSON for automation:

```bash
scan_dir="$(mktemp -d)"
./aclguard status --json > "$scan_dir/status.json"
./aclguard alerts --recent --json > "$scan_dir/alerts.json"
./aclguard correlate --attack kerberoasting --json > "$scan_dir/correlate-kerberoasting.json"
./aclguard analyze --incident latest --json > "$scan_dir/incident-latest.json"
./aclguard metrics --throughput --json > "$scan_dir/metrics-throughput.json"
```

Each command performs its own LDAP scan in the current implementation. Expect timestamps and elapsed-time measurements to differ between files. `ACLGUARD_SCAN_TIME` can fix displayed scan timestamps for deterministic tests, but it does not make scan duration deterministic.

If a legacy per-user export is required, use bare export flags and move the default files afterward:

```bash
(
  umask 077
  ./aclguard --export-json --export-csv
)
mv aclguard_users.json "$scan_dir/users.json"
mv aclguard_users.csv "$scan_dir/users.csv"
```

Filename arguments after `--export-json` or `--export-csv` are currently rejected as unknown commands. Legacy exports are deprecated; do not build new automation around them.

## 7. Triage results as leads, not proof

ACLGuard's permission flags come from direct group DNs, well-known group SID evidence when available, primary-group RIDs, and bounded keyword heuristics. They do not prove effective access. Before reporting or acting on a finding:

1. Identify the exact user, group DN, primary group, and permission flag.
2. Inspect the group's real ACLs, delegation, nested membership, and ownership in the directory.
3. Check whether the account is enabled, a computer account, a service account, or otherwise constrained.
4. Validate whether the mapped ATT&CK technique is actually plausible in the environment.
5. Record contradictory evidence when the heuristic is a false positive.

Use the risk score to order review, not as a probability or exploitability score. Details and weights are in [USAGE.md](USAGE.md#interpret-the-risk-score) and [ADR 0004](adr/0004-group-heuristics-are-review-leads.md).

## 8. Handle evidence

- Keep `$scan_dir` private; it contains sensitive directory intelligence.
- Use subcommand JSON when exact values matter; text output escapes control characters.
- Redact usernames, DNs, hostnames, and domain names before publication.
- Delete temporary scan directories when the engagement or lab validation ends:

```bash
rm -rf "$scan_dir"
unset ACLGUARD_BIND_PW
```

## Troubleshooting

| Symptom | Meaning | Operator action |
| --- | --- | --- |
| `LDAP configuration missing` | One or more of the four required connection variables is empty or unset. | Re-check that the four variables are exported without printing the password value; export missing variables. |
| `LDAP StartTLS failed` or `LDAP negotiated TLS is below TLS 1.2 or unavailable` | The directory could not establish a verified TLS session meeting the required minimum before bind. | Prefer LDAPS, fix the server certificate and trust chain, export the private CA in `ACLGUARD_LDAP_TLS_CA_FILE` when needed, or enable StartTLS; do not bypass verification or retry with plaintext. |
| `LDAP bind failed` | Bind DN, password, server policy, network path, or LDAP signing requirements prevented authentication. | Verify credentials and DN independently; check server LDAP policy; do not retry repeatedly against production. |
| `Directory results are incomplete` or exit `1` after size/time/administrative limit | The server did not return the complete search. The CLI correctly refuses a partial audit. | Narrow the base DN, increase server/client limits where authorized, or fix directory performance; do not use partial output. |
| `LDAP ranged memberOf ...` error | A large group-membership attribute could not be retrieved completely or continuously. | Treat the scan as incomplete; investigate server response and permissions. |
| `search reference(s) ... were not followed` | The search crossed a naming-context referral, and the client intentionally did not chase it. | Run a separate scan against the referenced domain/base DN. |
| `Failed to read mock fixture` | The current working directory is not the repository root or `data/mock/` is missing. | `cd` to the repository root and retry. |
| `Attack '<name>' not found` | No correlation exists for that attack in fixture/live evidence. | Use `kerberoasting` or `privilege_escalation` for mock fixtures; use `--json` alerts/incidents to inspect live evidence. |
| `No incidents available for analysis` | The live scan produced neither Kerberoasting nor privileged-membership incidents. | Inspect alerts first; absence of incidents is not proof of a clean directory. |
| `Unknown command: out.json` or another filename | A filename followed a legacy export flag and was parsed as a subcommand. | Run bare `--export-json`/`--export-csv`, then move the default files. |
| Legacy export says `export open failed` or `export write failed` | The output could not be safely opened, truncated, written, or closed; a symlink or unwritable path is a common cause. | Choose a writable regular-file location and remove conflicting symlinks. The CLI exits non-zero; do not treat the export as complete. |

## Evidence checklist for review handoff

A complete handoff should include:

- exact commit or version used (`./aclguard --version` plus repository commit)
- whether evidence was mock, lab live LDAP, or production-like authorized data
- commands run, with secrets removed
- scan timestamp and base DN scope, redacted as needed
- raw JSON artifacts stored privately
- analyst notes distinguishing heuristic leads from verified access
- validation status of `make test` and live smoke testing
