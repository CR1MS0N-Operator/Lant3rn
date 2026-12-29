# Lantern Architecture

This document describes the architecture of **Lantern** (codename for ACLGuard's next generation) and the current C implementation it is being rewritten from.

Two layers are documented:

1. **Current C baseline** (v2.0.0 "Purple") — what ships today, preserved as the working implementation while the rewrite lands.
2. **Lantern Go target** — the planned architecture: project layout, graph model, CLI/TUI surface, and integration contracts.

Everything under the "Lantern" heading is the target design; nothing in this section exists in the tree yet.

Supplementary visual models live in [docs/DIAGRAMS.md](docs/DIAGRAMS.md). The decisions that constrain both layers are recorded in [docs/adr/](docs/adr/README.md), and implementation sequencing is scoped in [ROADMAP.md](ROADMAP.md).

---

## 1. Current C Baseline

### 1.1 Layout

```
src/
├── main.c              # Entry point, CLI parsing, legacy export flags
├── ldap.c              # LDAP connectivity, paged user enumeration, ranged memberOf retrieval, permission analysis
├── ldap_insights.c     # Live subcommand output: status, alerts, correlate, analyze, metrics
├── config.c            # Environment-variable configuration
├── export.c            # JSON export and CSV with RFC 4180 quoting
├── error_handler.c     # Centralized error handling
├── mock.c              # Offline fixture-backed output for --mock mode
└── term_escape.c       # Terminal output escaping

include/
├── types.h             # ADUser struct, permission flags, MITRE fields
├── config.h            # Config struct + env var names + version macros
├── aclguard_ldap.h     # LDAP function declarations
├── export.h            # Export declarations
├── error_handler.h     # Error declarations
├── ldap_insights.h     # Subcommand output declarations
├── mock.h              # Mock data declarations
└── term_escape.h       # Terminal escaping declarations

tests/                  # csv_export_test, term_escape_test, test_memberof, group_match_test, ldap_transport_test, ldap_insights_regression, smoke tests
scripts/                # demo_mock.sh, simulate_kerberoasting.py, record_demo.go
data/mock/              # Mock fixtures
```

### 1.2 Data flow

```mermaid
flowchart LR
    Env["Environment config<br/>ACLGUARD_*"] --> Main["main.c<br/>CLI dispatch"]
    Main -->|live mode| LDAP["ldap.c<br/>fetch_real_users"]
    LDAP --> Paged["LDAPv3 paged subtree search<br/>500 entries requested per page"]
    Paged -->|bind and search requests| AD[("Active Directory<br/>over LDAP")]
    AD -->|user entries| Entries["User entries"]
    Paged -->|incomplete search| Fail["Fail closed:<br/>no partial audit"]
    Entries --> Range["Complete memberOf<br/>follow ranged continuations"]
    Range -->|range gap or retrieval failure| Fail
    Range --> SIDs["Resolve well-known group SIDs<br/>after paging completes"]
    SIDs --> Analyze["analyze_user_permissions"]
    Analyze --> Users["ADUser[]"]
    Users --> Insights["ldap_insights.c<br/>status / alerts / correlate / analyze / metrics"]
    Users --> Export["export.c<br/>legacy CSV / JSON"]
    Insights --> Stdout["Terminal / JSON stdout"]
    Export --> Files["CSV / JSON files"]
    Main -->|--mock| Mock["mock.c<br/>reads data/mock JSON fixtures"]
    Mock --> Stdout
```

Live collection is fail-closed. Before a network bind, `ldap.c` requires TLS 1.2 or newer and a trusted server certificate with a matching subject alternative name. Each failover endpoint must pass these checks independently.

The collector uses LDAPv3 simple bind, disables referral chasing, and pages the user search. Size/time/administrative limit errors, malformed pages, and incomplete ranged `memberOf` retrieval make `fetch_real_users` fail instead of emitting a partial user set. Referrals to other naming contexts are not followed; their count is warned about after the search. Group SID resolution is deliberately deferred until paging completes so those base-object lookups do not interleave with the paged search on the same connection. Mock mode is a separate fixture-backed path: it does not connect to LDAP and does not build `ADUser` records.

### 1.3 Core data structure (`ADUser`)

```c
typedef struct {
    char *username;   // sAMAccountName or uid
    char *cn;         // Common Name
    char *dn;         // Distinguished Name
    char *mail;       // Email
    char **memberOf;  // Group membership DNs
    int *group_rids;  // Per-group well-known RID (>0), look-alike (-1), unknown (0); may be NULL
    int memberOfCount;
    int primaryGroupID;  // AD primary group RID, -1 when unknown
    int has_spn;      // servicePrincipalName is present
    int is_computer;  // Computer account evidence from objectClass/UAC

    struct {
        int isAdmin;           // Domain/Enterprise Admin membership
        int canResetPasswords; // Password reset permission
        int canModifyACLs;     // WriteDACL permission
        int canDelegateAuth;   // Authentication delegation
        int hasServiceAcct;    // Service account privileges
        int isPrivileged;      // Any privileged membership
        int canReadSecrets;    // Read sensitive attributes
        int canWriteSecrets;   // Write sensitive attributes
    } perms;

    int risk;              // Risk score 0-100
    char *mitre_attack;    // Primary MITRE ATT&CK technique ID
    char *mitre_name;      // Human-readable technique name
} ADUser;
```

### 1.4 Analysis model

Analysis is **group-membership based**: permission flags derive from matching every collected `memberOf` DN against known high-risk groups and from mapping well-known privileged `primaryGroupID` RIDs, then a weighted risk score is computed (admin +40, write secrets +35, delegation +30, password reset +25, read secrets +20, ACL modify +20, service account +15; capped at 100). No raw DACL/ACE parsing. Direct memberships only — no transitive resolution.

Live alert detectors use separate evidence rules. Kerberoasting alerts require `servicePrincipalName` on a non-computer account; computer accounts are identified from `objectClass` and `userAccountControl`. The LDAP enumeration detector counts returned `memberOf` values rather than commas inside group DNs.

### 1.5 Build

`Makefile` with `gcc -Wall -Wextra -pedantic -O2`, linked against `-lldap -llber -ljson-c`. Targets: `all` (binary), `clean`, `test` (runs the CSV, terminal-escape, `memberOf`, group-match, LDAP transport, loopback wire, and LDAP-insights regression tests plus both smoke scripts).

### 1.6 Verification and decision anchors

The current-baseline behavior described above is anchored in executable code and regression tests rather than in historical wiki text:

| Boundary | Canonical anchor | Decision record |
| --- | --- | --- |
| CLI parsing and subcommand surface | `print_usage` and `main` in `src/main.c`; detailed behavior in [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) | [ADR 0006](docs/adr/0006-json-subcommands-over-legacy-exports.md) |
| LDAP paging, referrals, ranged `memberOf`, and SID timing | `fetch_real_users` and ranged-retrieval helpers in `src/ldap.c`; `tests/test_memberof.c` | [ADR 0003](docs/adr/0003-fail-closed-ldap-evidence.md) |
| Permission inference and risk scoring | `classify_group`, `analyze_primary_group`, and `analyze_user_permissions` in `src/ldap.c`; `tests/group_match_test.c` | [ADR 0004](docs/adr/0004-group-heuristics-are-review-leads.md) |
| Mock/demo boundary | `src/mock.c`, `data/mock/`, `scripts/demo_mock.sh`, `scripts/record_demo.go` | [ADR 0005](docs/adr/0005-mock-fixtures-for-offline-demo.md) |
| Terminal, CSV, and JSON output handling | `src/term_escape.c`, `src/export.c`, `src/ldap_insights.c` | [ADR 0007](docs/adr/0007-protect-terminal-and-spreadsheet-consumers.md) |

Use the diagrams in [docs/DIAGRAMS.md](docs/DIAGRAMS.md) for operator trust boundaries, fail-closed gates, and the detailed analysis pipeline. They summarize this architecture; they do not replace the source and test anchors above.

---

## 2. Lantern Go Target

### 2.1 Goals

- Single static Go binary, stdlib-first; exactly one external dependency (LDAP client: `go-ldap/ldap/v3`).
- **Composable pipeline**: collect → graph → analyze → emit as separate internal packages, exposed as a common `pipeline` contract so stages can be swapped or reordered.
- Two surfaces over one core: scriptable **CLI** and interactive **TUI**.
- Deterministic, diffable output; same input → same bytes.

### 2.2 Planned project structure

```
lantern/
├── cmd/
│   ├── lantern/            # CLI entry point (cobra or stdlib flag)
│   └── lantern-tui/        # TUI entry point (bubbletea)
├── internal/
│   ├── collect/            # LDAP collection (users, groups, computers, OUs)
│   ├── graph/              # In-memory permission graph (nodes + typed edges)
│   ├── analyze/            # Risk scoring, path analysis, MITRE mapping
│   ├── output/             # JSON / CSV / text emitters
│   ├── config/             # env vars + optional config file
│   └── pipeline/           # stage wiring contract
├── pkg/
│   └── graph/              # Public graph types (importable by integrations)
├── testdata/               # LDIF fixtures for offline tests
├── go.mod
└── Makefile                # thin wrapper over go build/test/vet
```

### 2.3 Graph model

A directed property graph, BloodHound-inspired but deliberately smaller. Only edges that matter for abuse paths are modeled.

**Nodes**

| Kind | Represents | Key attributes |
|------|-----------|----------------|
| `User` | AD user principal | sAMAccountName, SID, enabled, adminCount |
| `Group` | AD group | sAMAccountName, SID, groupType |
| `Computer` | AD machine | dNSHostName, operatingSystem |
| `OU` | Organizational unit | distinguishedName |

**Edges** (directed, typed)

| Edge | Semantics | Abuse potential |
|------|-----------|-----------------|
| `MemberOf` | principal → group | privilege inheritance |
| `ForceChangePassword` | user → user | account takeover |
| `GenericAll` | principal → principal | full object control |
| `GenericWrite` | principal → principal | attribute/ACL manipulation |
| `WriteDacl` | principal → object | grant self any right |
| `WriteOwner` | principal → object | take ownership, then WriteDacl |
| `AllExtendedRights` | principal → object | reset password, modify membership |
| `HasSession` | user → computer | credential access (BloodHound-style) |

The graph is **in-memory** for a single scan (no database), with optional JSON graph export so external tooling can persist or query it.

```mermaid
flowchart LR
    U1[User: jdoe] -- MemberOf --> G1[Group: Domain Admins]
    U2[User: svc_audit] -- ForceChangePassword --> U1
    U2 -- GenericWrite --> U3[User: backup_svc]
    U3 -- HasSession --> C1[Computer: DC01]
```

### 2.4 CLI contract (target)

```
lantern collect --uri ldaps://dc01:636 --base-dn DC=corp,DC=local [--out graph.json]
lantern graph --in graph.json query "MemberOf->Group(name=Domain Admins)"
lantern audit [--risk-threshold 60] [--format json|csv|text]
lantern serve --in graph.json            # local HTTP/JSON API for tooling
```

Design rules:

- Every command reads **stdin or a file** and writes **stdout or a file** — no hidden state.
- `--format json` output must be stable: fixed field order, no timestamps unless `--timestamp` is passed (diff-friendly).
- Exit codes: `0` ok, `1` runtime error, `2` usage error, `3` risk threshold exceeded (for CI gates).
- Mock mode persists: `--mock` with `testdata/` LDIF fixtures, identical contract to live mode.

### 2.5 TUI (target)

Terminal-native graph exploration (Bubble Tea):

- **Tree/list view**: users, groups, computers — filter, sort by risk.
- **Graph view**: adjacency of the selected node's inbound/outbound edges.
- **Path view**: shortest abuse path between two principals (BFS over edges).
- Keys: `j/k` navigate, `Enter` expand, `p` path mode, `/` filter, `q` quit. All views render from the same `internal/graph` model.

### 2.6 Integration contracts

| Contract | Shape | Consumers |
|----------|-------|-----------|
| JSON findings | array of `Finding` objects, stable schema | CI gates, SIEM, harness pipelines |
| CSV findings | same fields, escaped | spreadsheets, compliance evidence |
| JSON graph | nodes + typed edges | research tooling, path queries |
| MITRE mapping | `technique_id` + `technique_name` per finding | detection engineering, Azrael Security research publication |
| Exit codes | 0/1/2/3 | CI/CD gates |
| Audit event | one JSON line per scan to stdout | NightForge harness collector |

**Finding schema (target):**

```json
{
  "principal": "jdoe",
  "principal_type": "User",
  "finding": "MemberOf Domain Admins",
  "edge": {"type": "MemberOf", "target": "Group:Domain Admins"},
  "risk": 90,
  "technique_id": "T1078.002",
  "technique_name": "Valid Accounts: Domain Accounts"
}
```

### 2.7 Security posture of the target

- **Read-only LDAP**: bind with a read-only account; no writes ever issued.
- **Protected LDAP transport by default**; the current C baseline already uses LDAPS or mandatory StartTLS, and the Lantern target adds GSSAPI without an insecure plaintext bypass.
- Credentials only via env var / config file with `0600` perms; never on the command line (visible in `ps`).
- Engagement data boundary: findings and graph exports are treated as sensitive AD data — see [SECURITY.md](SECURITY.md).

---

## 3. Migration path

| Step | Deliverable | Dependency |
|------|-------------|-----------|
| 1 | `internal/collect` LDAP → `[]User` (replaces `ldap.c`) | go-ldap client |
| 2 | `internal/graph` build nodes/edges from collected data | step 1 |
| 3 | `internal/analyze` port risk scoring + MITRE mapping | steps 1–2 |
| 4 | CLI subcommands match current C contract (drop-in) | steps 1–3 |
| 5 | Graph export + `lantern graph query` | step 2 |
| 6 | TUI (`lantern-tui`) | step 5 |
| 7 | `lantern serve` HTTP API | step 5 |

The C binary remains the supported baseline until step 4 lands and passes the same smoke tests.
