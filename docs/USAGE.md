# ACLGuard usage guide

[Back to the project](../README.md) · [Documentation wiki](README.md) · [CLI reference](CLI_REFERENCE.md) · [Operator runbook](OPERATOR.md) · [Architecture](../ARCHITECTURE.md) · [Roadmap](../ROADMAP.md) · [Security policy](../SECURITY.md)

This guide describes the **C v2.0.0 “Purple”** baseline. The Lantern Go CLI, graph, and TUI are planned; their target contract is separate in [ARCHITECTURE.md](../ARCHITECTURE.md).

## Build

Build requirements: GCC, Make, OpenLDAP (`libldap`/`liblber`), and JSON-C development headers. Python 3 is also required for `make test`. For Ubuntu/Debian:

```bash
sudo apt install build-essential libldap2-dev libjson-c-dev python3
make clean && make
```

The resulting binary is `./aclguard` and links system libraries; this is not a static Go build. Run the following commands from the repository root.

## Try it offline

```bash
./aclguard --mock status
./aclguard --mock alerts --recent
./aclguard --mock correlate --attack kerberoasting
./aclguard --mock analyze --incident latest
./aclguard --mock metrics --throughput
```

Mock mode reads bundled synthetic JSON fixtures from `data/mock/`. It demonstrates command and output behavior, not a live directory scan. Every subcommand accepts `--json`:

```bash
./aclguard --mock status --json
```

The status response has a `summary` string and a `data` object. Alert counts, fixture version, and timestamps reflect the fixture contents, not measurements of a live environment. See the [status fixture](../data/mock/status.json) for a complete example.

For the scripted demonstration, use `./scripts/demo_mock.sh`; it displays the existing fixtures without changing them. A reproducible terminal recording of the real mock commands is embedded in the [project README](../README.md#quick-start) and documented in [DEMO.md](DEMO.md). The offline smoke test (`make test`) runs `scripts/simulate_kerberoasting.py`, which adds a synthetic alert and updates fixture status; inspect any resulting fixture changes before committing.

## Connect to a directory

Use only systems you own or are authorized to assess, with a dedicated read-only account. Live LDAP connections are transport-encrypted: prefer `ldaps://`; an `ldap://` URI is upgraded with mandatory StartTLS before binding and fails closed when TLS cannot be established. Certificate and hostname verification are mandatory and TLS 1.2 is the minimum protocol version. GSSAPI is planned, not provided by these instructions. Read the [credential, transport, and data boundaries](../SECURITY.md) first.

All connection settings come from the environment; there is no config-file loader in the C baseline.

| Variable | Purpose |
| --- | --- |
| `ACLGUARD_LDAP_URI` | LDAP URI, for example `ldaps://ad.lab.example:636` |
| `ACLGUARD_BIND_DN` | Distinguished name of a read-only bind account |
| `ACLGUARD_BIND_PW` | Bind password |
| `ACLGUARD_BASE_DN` | Base DN for directory searches |
| `ACLGUARD_LDAP_TLS_CA_FILE` | Optional PEM file for a private enterprise CA used to verify the directory certificate |

Optional live-output controls are separate from the connection settings:

| Variable | Purpose |
| --- | --- |
| `ACLGUARD_ALERTS_FILE` | JSON file whose alerts are appended to live `alerts --recent` output. Use either a top-level array or the fixture-shaped `data.recent` array. |
| `ACLGUARD_SCAN_TIME` | RFC 3339 timestamp override used in generated live-scan output, primarily for deterministic tests. |
| `ACLGUARD_METRIC_ACCURACY` | Calibrated accuracy value for `metrics --accuracy`. |
| `ACLGUARD_METRIC_PRECISION` | Calibrated precision value for `metrics --accuracy`. |
| `ACLGUARD_METRIC_RECALL` | Calibrated recall value for `metrics --accuracy`. |

When none of the metric calibration variables is set, `metrics --accuracy` reports the share of scanned users receiving any permission classification and marks the result `calibrated: false`; it is not independent detection validation.

Use [.env.example](../.env.example) as a reference, never a place for real credentials. Example setup in Bash, with a password prompt instead of a literal in shell history:

```bash
export ACLGUARD_LDAP_URI="ldaps://ad.lab.example:636"
export ACLGUARD_BIND_DN="CN=AuditReader,CN=Users,DC=lab,DC=example"
export ACLGUARD_BASE_DN="DC=lab,DC=example"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW

./aclguard status --json
unset ACLGUARD_BIND_PW
```

Omit `--mock` to query LDAP. Each network endpoint needs a trusted certificate with a matching subject alternative name (SAN). A Common Name alone is insufficient. Use a matching DNS SAN for a hostname or an IP SAN for an IP address. OpenLDAP 2.5 can check `localhost` against the machine hostname, so use the certified hostname or a loopback IP with a matching IP SAN for local tests.

When the directory uses a private enterprise CA, export that CA in PEM form and set `ACLGUARD_LDAP_TLS_CA_FILE` before running. Treat live output as sensitive directory intelligence; redact usernames, DNs, and domain names before publication.

Live runs page through `(objectClass=person)` under the base DN with the LDAPv3 paged results control, requesting 500 entries per page (the server may return fewer). If the server rejects the search or stops it early (size limit, time limit, administrative limit), the CLI prints an error and exits `1` instead of reporting a partial audit. When Active Directory ranges a large `memberOf` attribute, ACLGuard follows the remaining ranges; failure to complete that retrieval also exits `1`. Search references to other naming contexts are not followed; the CLI prints a warning with their count.

## CLI reference

The concise grammar is below; [CLI_REFERENCE.md](CLI_REFERENCE.md) is the canonical detailed reference for dispatcher behavior, JSON shapes, output caveats, exit statuses, environment variables, and compatibility notes.

```text
aclguard status [--json]
aclguard alerts --recent [--json]
aclguard correlate --attack <name> [--json]
aclguard analyze --incident <latest|id> [--json]
aclguard metrics --throughput|--accuracy|--scale [--json]
aclguard --mock <subcommand> ...
```

| Command | Purpose |
| --- | --- |
| `status` | Directory posture summary |
| `alerts --recent` | Recent high-risk findings |
| `correlate --attack kerberoasting` | Correlate signals for a named attack |
| `analyze --incident latest` | Break down the latest incident-style finding |
| `metrics --throughput` | Scan throughput view |
| `metrics --accuracy` | Accuracy view; not independent detection validation |
| `metrics --scale` | Scale view |

Use `./aclguard --help` for the built-in syntax reference. Mock views use fixture data; they do not validate detection accuracy or performance.

## JSON and legacy exports

Subcommand JSON is an object with `summary` and `data` fields; the fields inside `data` depend on the command. Prefer this interface for automation:

```bash
./aclguard --mock alerts --recent --json > alerts.json
```

Legacy exports remain available but are deprecated. They query live LDAP and write per-user records, not the subcommand envelope. Keep the non-secret connection variables from the directory setup above, then prompt for the password again (the earlier example unsets it). In the current C CLI, the legacy flags work only without filename arguments: a filename is incorrectly parsed as a subcommand and rejected as an unknown command. Run the bare flags, let the CLI write its default filenames, then move those files if names or locations matter. The CLI writes exports owner-only and refuses output symlinks where the platform supports it:

```bash
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW
export_dir="$(mktemp -d)"
./aclguard --export-json --export-csv
mv aclguard_users.json "$export_dir/users.json"
mv aclguard_users.csv "$export_dir/users.csv"
unset ACLGUARD_BIND_PW
```

The JSON export is an array containing identity fields (`username`, `cn`, `email`, `groups` as an array of DNs, `primaryGroupID`), permission flags, a risk score, and ATT&CK identifiers. The CSV export joins group DNs with semicolons and has these columns: `Username`, `CN`, `Email`, `Groups`, the seven permission flags, `Risk`, `MITRE_Attack_ID`, and `MITRE_Attack_Name`; it does not include `primaryGroupID`. Text fields are quoted as RFC 4180 describes, so embedded commas, quotes, and line breaks stay inside their cells. Values that could be interpreted as spreadsheet formulas, including whitespace-prefixed formulas, are prefixed with a single quote; plain CSV readers retain that protective apostrophe as part of the value, so prefer JSON for exact automation input. Do not assume live runs are byte-identical: scan timestamps and measured timings can vary. `ACLGUARD_SCAN_TIME` fixes only displayed scan timestamps for deterministic tests, not elapsed-time metrics.

Text (non-`--json`) output escapes control characters in directory-derived and external-alert fields before printing: a value containing an ESC byte appears as the literal text `\x1b`. Backslashes are not escaped, so a value that literally contains `\x1b` looks the same; use `--json` (for example `alerts --recent --json`) or the legacy JSON export for user records when you need exact values; both are written unchanged.

Live LDAP alerts use directory evidence rather than account-name guesses: Kerberoasting alerts require a non-computer account with `servicePrincipalName`, and the enumeration detector counts `memberOf` values rather than commas inside group DNs.

## Interpret the risk score

The C implementation infers permission flags from `memberOf`; it does not read effective ACLs. Each `memberOf` value is parsed as its own DN and only the group's own CN (the first RDN) is classified, so parent OU and domain components never contribute. Well-known privileged `primaryGroupID` RIDs are also mapped. Built-in privileged groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Group Policy Creator Owners, Domain Controllers, Key Admins, Enterprise Key Admins, Account Operators, Backup/Server/Print Operators, Power Users, Remote Desktop Users, Cert Publishers) are matched by well-known SID when the directory exposes `objectSid` and `isCriticalSystemObject` (Active Directory), so renamed or localized groups are still caught and same-named look-alikes are not. Without SIDs (for example OpenLDAP), and for DnsAdmins, which has no fixed RID, those groups are matched by exact, case-insensitive CN. The remaining signals are whole-word, case-insensitive keyword heuristics on the CN. Weights are added once per matching group and capped at 100. The ATT&CK label follows the implementation's permission-priority order, not a complete list of every technique a principal might enable.

### Current group and keyword evidence

| Evidence in the group CN | Permission signal |
| --- | --- |
| Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, Group Policy Creator Owners, Key Admins, Enterprise Key Admins, Administrators, DnsAdmins | Admin membership |
| Account Operators | Password reset |
| Cert Publishers, Power Users, Server Operators, Print Operators, Backup Operators, Remote Desktop Users | ACL modification |
| `Help Desk`, `Helpdesk`, or `Password Reset` as whole words | Password reset |
| `Service`, `SQL`, `IIS`, or `Exchange` as whole words | Service account |
| `Delegation` as a whole word | Authentication delegation |
| `Secret` plus `Read` or `Reader` as whole words | Read secrets |
| `Secret` plus `Write` or `Writer` as whole words | Write secrets |

Keyword matching is case-insensitive and recognizes CamelCase boundaries, so `SQLServerAdmins` can match the service signal while `SECRETARIAT READERS` does not match the secret signal. A trailing plural `s` is accepted for keyword terms. These rules are regression-tested in `tests/group_match_test.c`.

The `isPrivileged` rollup is narrower than its name suggests in the current implementation: admin, password-reset, and ACL-modification evidence set it, while service-account, delegation, read-secret, and write-secret evidence do not. Live “Privileged Group Change” alerts use that narrower rollup. Treat `isPrivileged` as current alert semantics rather than a union of every permission flag; the roadmap tracks the design decision needed here.

| Signal | Weight per matching group | Current ATT&CK mapping |
| --- | --- | --- |
| Admin membership | 40 | T1078.002 — Valid Accounts: Domain Accounts |
| Write secrets | 35 | T1098 — Account Manipulation |
| Authentication delegation | 30 | T1484.001 — Group Policy Modification |
| Password reset | 25 | T1098 — Account Manipulation |
| Read secrets | 20 | T1552 — Unsecured Credentials |
| ACL modification | 20 | T1484 — Domain Policy Modification |
| Service account | 15 | T1558.003 — Kerberoasting |

These are the tool's existing mappings, not confirmation of exploitability. Direct group-name heuristics can produce false positives or miss real permissions. There is no nested-group resolution, raw DACL/ACE parsing, Entra ID support, or multi-forest analysis.

## Verify the baseline

```bash
make test
```

This runs the CSV export, terminal-escape, `memberOf`, group-match, LDAP-transport, and LDAP-insights regression tests, the offline smoke test, and the live LDAP smoke test. The latter skips unless all four `ACLGUARD_*` connection variables are set. The offline test rebuilds the CLI and runs the alert simulation, which can modify mock fixtures. A passing offline run is not evidence of a successful LDAP connection.

For development conventions, see [CONTRIBUTING.md](../CONTRIBUTING.md). For future graph and integration work, see [ARCHITECTURE.md](../ARCHITECTURE.md), [ROADMAP.md](../ROADMAP.md), and [integration targets](INTEGRATIONS.md). For the decisions behind current boundaries, see the [ADR index](adr/README.md).
