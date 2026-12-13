# ACLGuard CLI reference

Exact command surface for the **C v2.0.0 “Purple”** binary. This reference was checked against `print_usage()` and the command dispatcher in `src/main.c`, mock behavior in `src/mock.c`, and the offline smoke test. It does not describe the planned Lantern Go CLI; that target contract is in [ARCHITECTURE.md](../ARCHITECTURE.md#24-cli-contract-target).

Run commands from the repository root. Mock mode loads fixture files through the relative path `data/mock/`; running from another directory without those files fails.

## Invocation grammar

```text
aclguard [--mock] [--json] <subcommand> [subcommand options]
aclguard --help|-h
aclguard --version|-v
aclguard [--export-csv] [--export-json]      # deprecated legacy report/export path
```

Concrete subcommands:

```text
aclguard status [--json]
aclguard alerts --recent [--json]
aclguard correlate --attack <name> [--json]
aclguard analyze --incident <latest|id> [--json]
aclguard metrics --throughput [--json]
aclguard metrics --accuracy [--json]
aclguard metrics --scale [--json]
```

`--mock` can be placed before or after the subcommand because the dispatcher scans all arguments for global flags:

```bash
./aclguard --mock status --json
./aclguard --json status --mock
```

Both forms write the same status JSON in the current implementation.

## Global flags

| Flag | Current behavior |
| --- | --- |
| `--mock` | Reads synthetic fixtures from `data/mock/`; no LDAP connection, credential use, network access, or `ADUser` analysis path. |
| `--json` | Writes machine-readable JSON for the selected subcommand instead of text output. |
| `--help`, `-h` | Prints usage to stdout and exits `0`. |
| `--version`, `-v` | Prints `ACLGuard v2.0.0 "Purple"` and exits `0`. |
| `--export-csv` | Deprecated legacy live-LDAP report/export path; writes `aclguard_users.csv` after a successful scan. |
| `--export-json` | Deprecated legacy live-LDAP report/export path; writes `aclguard_users.json` after a successful scan. |

### Dispatcher compatibility notes

These are observations of current behavior, not a stability contract:

- The first argument that does not start with `-` is treated as the subcommand. Extra positional tokens are not generally rejected.
- Unknown dash-prefixed flags are currently ignored when a valid subcommand is present. Do not rely on this; it can hide typos.
- Although usage text shows optional filenames for the legacy export flags, a filename is currently parsed as the first positional token and rejected as an unknown command. Use the bare flags and move the default output files afterward.
- The legacy export path prints the full terminal report even when export flags are present.
- `--mock` does not make legacy exports offline-safe: when `--export-json` or `--export-csv` is the invoked path, the legacy handler still attempts live LDAP.
- `--json` does not change the legacy terminal report or the legacy export file format.

The [roadmap](../ROADMAP.md) tracks CLI parser hardening and the legacy-export decision.

## Exit status

| Exit status | Current meaning |
| --- | --- |
| `0` | Success, `--help`, or `--version`. The live LDAP smoke script also exits `0` when it skips because credentials are absent. |
| `1` | Usage error, unknown command, missing required subcommand option, missing LDAP configuration, LDAP/search failure, incomplete evidence retrieval, no users returned, missing fixture, or no matching attack/incident/metric. |

The `2` usage-error and `3` risk-threshold codes appear only in the planned Lantern target design; the C binary does not implement them.

## Subcommands

### `status`

Purpose: summarize the current scan or fixture posture.

```bash
./aclguard --mock status
./aclguard --mock status --json
```

Text output includes total alerts, open incidents, detector count, and last refresh. JSON output has this envelope:

```json
{
  "summary": "Mock status OK. 4 alerts, 2 incidents, 4 detectors.",
  "data": {
    "mode": "mock",
    "fixtures_version": "2026-02-01-sim",
    "alerts_total": 4,
    "incidents_open": 2,
    "detectors": 4,
    "last_refresh": "2026-02-01T09:10:00Z"
  }
}
```

In live mode the same envelope is generated from LDAP evidence. `mode` is `ldap`, `fixtures_version` is `live`, and `last_refresh` is the scan timestamp or `ACLGUARD_SCAN_TIME` when that override is set.

### `alerts --recent`

Purpose: list recent alert-style findings.

```bash
./aclguard --mock alerts --recent
./aclguard --mock alerts --recent --json > alerts.json
```

`--recent` is required. In live mode the CLI derives alerts from scanned users:

- **Kerberoasting**: a non-computer account has `servicePrincipalName`; severity is `critical` when the account risk is at least 60, otherwise `high`.
- **Privileged Group Change**: administrative or otherwise privileged group evidence is present; severity `high`.
- **Unusual LDAP Enumeration**: the account has at least 10 direct `memberOf` values; severity `medium`.

Live alert identifiers are generated as `AL-LDAP-0001` and upward in sorted user order. `ACLGUARD_ALERTS_FILE` can append external alert objects; see [Usage guide](USAGE.md#connect-to-a-directory).

Mock output is fixture narrative data. It demonstrates shape and workflow but does not validate detection logic.

### `correlate --attack <name>`

Purpose: return the correlation record for a named attack pattern.

```bash
./aclguard --mock correlate --attack kerberoasting
./aclguard --mock correlate --attack privilege_escalation --json
```

Attack names are matched case-insensitively. The bundled mock fixture contains `kerberoasting` and `privilege_escalation`. Live mode can generate those correlations only when supporting evidence exists in the scan. An unknown or unsupported attack exits `1` and writes an error to stderr.

Mock text output includes incident id, confidence, signals, impact, and notes. Live text output is intentionally shorter in the current implementation: incident id and confidence. Use `--json` for the full correlation object.

### `analyze --incident <latest|id>`

Purpose: inspect one incident-style aggregate.

```bash
./aclguard --mock analyze --incident latest
./aclguard --mock analyze --incident INC-2206 --json
```

`latest` resolves to the fixture's `latest_incident_id` in mock mode or the highest-priority generated live incident when one exists. The bundled mock fixture contains `INC-2207` and `INC-2206`.

Mock text output includes title, severity, status, timestamps, findings, and recommendations. Live text output currently includes title, severity, and status only. Use `--json` for findings, recommendations, related alerts, and timestamps.

### `metrics --throughput|--accuracy|--scale`

Purpose: show one scan or fixture metric family.

```bash
./aclguard --mock metrics --throughput
./aclguard --mock metrics --accuracy --json
./aclguard --mock metrics --scale
```

Exactly one metric selector is required. If several are present, the last recognized selector in command-line order wins because the dispatcher scans arguments sequentially. Do not rely on multi-selector invocations.

| Metric | Live meaning | Caveat |
| --- | --- | --- |
| `throughput` | `(users / scan seconds) * 60`, reported as integer `objects/min`; `p95_ms` is the whole scan duration in milliseconds, not a percentile of per-object timings. | Elapsed time varies between runs. |
| `accuracy` | Without calibration variables, the share of scanned users receiving any permission classification, with `calibrated: false`. | This is coverage of the heuristic classifier, not independent detection accuracy. |
| `scale` | Fixed single-forest/single-domain/single-DC shape plus scanned user count. | It is not a forest discovery inventory. |

`ACLGUARD_METRIC_ACCURACY`, `ACLGUARD_METRIC_PRECISION`, and `ACLGUARD_METRIC_RECALL` override the accuracy values and mark the result calibrated when at least one is set. Missing calibrated values default to `0.0`; the CLI does not validate ranges.

## Output contract

### Text output

Text output is for operators. Directory-derived and external-alert fields printed by live text output pass through terminal control-character escaping: an ESC byte is displayed as the literal text `\x1b`. Backslashes themselves are not escaped, so text output can be ambiguous when the original value literally contained `\x1b`.

### JSON output

Subcommand JSON is the preferred automation interface. It is a JSON object with at least:

```json
{
  "summary": "human-readable one-line summary",
  "data": {}
}
```

`metrics` also includes a top-level `"metric"` field. JSON values are not terminal-escaped or CSV-transformed. The current C implementation does not promise a versioned schema, fixed key order, or byte-identical live output; scan timestamps, elapsed time, directory contents, and external alert inputs can change. Stable diff-friendly output is a Lantern target requirement, not a current guarantee.

### Legacy exports

The deprecated legacy path queries live LDAP, prints a terminal report, and can write:

- `aclguard_users.json`
- `aclguard_users.csv`

Use bare flags; filename arguments are rejected as described above.

The JSON export is an array of user objects with identity fields, `groups`, `primaryGroupID`, permission flags, `risk`, `mitre_attack_id`, and `mitre_attack_name`. The CSV export has these columns:

```text
Username,CN,Email,Groups,IsAdmin,CanResetPass,CanModifyACL,CanDelegate,HasServiceAcct,CanReadSecrets,CanWriteSecrets,Risk,MITRE_Attack_ID,MITRE_Attack_Name
```

CSV text fields are quoted, embedded quotes are doubled, group DNs are joined with semicolons, and values that spreadsheet applications could interpret as formulas receive a protective apostrophe. Plain CSV readers retain that apostrophe as data. Prefer subcommand JSON or legacy JSON for exact automation input.

## Environment variables

Connection variables:

| Variable | Required for live mode | Purpose |
| --- | --- | --- |
| `ACLGUARD_LDAP_URI` | Yes | LDAP server URI. Prefer `ldaps://`; an `ldap://` URI is upgraded with mandatory StartTLS before binding. Certificate and hostname verification and TLS 1.2 are required. Comma- or whitespace-separated failover endpoints must use the same transport. |
| `ACLGUARD_LDAP_TLS_CA_FILE` | No | Optional PEM file for a private enterprise CA used to verify the directory certificate. |
| `ACLGUARD_BIND_DN` | Yes | Read-only bind account DN. |
| `ACLGUARD_BIND_PW` | Yes | Bind password. Use a secret prompt; never put it on the command line. |
| `ACLGUARD_BASE_DN` | Yes | Search base DN. |

Output/test controls:

| Variable | Purpose |
| --- | --- |
| `ACLGUARD_ALERTS_FILE` | Appends external alert objects to live `alerts --recent` output. Accepts either a top-level array or fixture-shaped `data.recent` array. |
| `ACLGUARD_SCAN_TIME` | RFC 3339 timestamp override for generated live-scan output, primarily for deterministic tests. It does not control elapsed-time metrics. |
| `ACLGUARD_METRIC_ACCURACY` | Calibrated accuracy value for `metrics --accuracy`. |
| `ACLGUARD_METRIC_PRECISION` | Calibrated precision value for `metrics --accuracy`. |
| `ACLGUARD_METRIC_RECALL` | Calibrated recall value for `metrics --accuracy`. |

There is no config-file loader in the C baseline. `.env.example` is a template only; do not place real credentials in it.

## Verification commands

```bash
make clean && make
make test
./tests/smoke_test.sh
./scripts/demo_mock.sh
go run scripts/record_demo.go --no-build --print-sha256
```

`tests/ldap_smoke_test.sh` is included in `make test` but skips with exit `0` when the four connection variables are absent. The demo recorder executes only mock-mode commands and does not contact LDAP.
