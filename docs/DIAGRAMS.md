# Diagrams

Visual models for the current C implementation, operator evidence boundary, and planned Lantern target. Diagrams are documentation aids, not independent sources of truth. The implementation anchors linked from each section and the ADRs in [adr/README.md](adr/README.md) are more precise.

## Current data and trust boundary

```mermaid
flowchart LR
    subgraph Host[Operator host]
        Env["ACLGUARD_* environment<br/>bind secret in memory"]
        CLI["aclguard C v2.0.0<br/>main.c dispatcher"]
        MockFixtures["data/mock/*.json<br/>synthetic fixtures"]
        Stdout["stdout<br/>text or subcommand JSON"]
        Files["legacy exports<br/>aclguard_users.json/csv"]
    end

    subgraph Directory[Directory trust boundary]
        AD[("LDAP directory<br/>Active Directory or OpenLDAP")]
    end

    Env --> CLI
    CLI -->|--mock path| MockFixtures
    MockFixtures --> Stdout
    CLI -->|live path<br/>TLS-protected LDAPv3 simple bind + paged search| AD
    AD -->|user entries, memberOf,<br/>primaryGroupID, SPN, objectClass| CLI
    CLI --> Stdout
    CLI --> Files
```

Important boundary facts:

- Mock mode never crosses the directory trust boundary.
- Live mode reads directory data and writes sensitive evidence locally.
- Live simple bind is protected by LDAPS or mandatory StartTLS, with certificate/hostname verification and a TLS 1.2 minimum before credentials are sent; read [SECURITY.md](../SECURITY.md) before live use.
- Text output is presentation-protected; JSON preserves exact values. See [ADR 0007](adr/0007-protect-terminal-and-spreadsheet-consumers.md).

## Current collection and fail-closed gates

```mermaid
flowchart TD
    Start[Live subcommand] --> Config[Load ACLGUARD_* config]
    Config --> Connect[Connect LDAPS endpoint<br/>or upgrade LDAP with StartTLS]
    Connect --> TLSCheck{Certificate valid and<br/>TLS version at least 1.2?}
    TLSCheck -- no --> Fail[Exit 1<br/>no credentials sent]
    TLSCheck -- yes --> Bind[LDAPv3 simple bind<br/>referral chasing disabled]
    Bind --> Page[Paged subtree search<br/>objectClass=person, requested page size 500]
    Page --> PageCheck{Complete page/result?}
    PageCheck -- no --> Fail[Exit 1<br/>no partial audit]
    PageCheck -- yes --> Entry[Parse user entry]
    Entry --> Range{Ranged memberOf complete?}
    Range -- no --> Fail
    Range -- yes --> MorePages{More pages?}
    MorePages -- yes --> Page
    MorePages -- no --> SID[Resolve well-known group SIDs<br/>after paging completes]
    SID --> Analyze[analyze_user_permissions]
    Analyze --> Output[Subcommand JSON/text<br/>or legacy report/export]
```

Implementation anchors: `fetch_real_users`, `parse_user_entry`, `fetch_remaining_memberof_ranges`, and `resolve_group_rids` in `src/ldap.c`; decision context in [ADR 0003](adr/0003-fail-closed-ldap-evidence.md).

## Current analysis pipeline

```mermaid
flowchart TD
    MemberOf["memberOf DN values"] --> CN["Parse first RDN group CN"]
    MemberOf --> RIDs["Resolve group objectSid evidence<br/>when AD inventory is available"]
    Primary["primaryGroupID"] --> PrimaryRIDs["Map selected privileged RIDs"]
    CN --> Keywords["Exact built-in names +<br/>whole-word keyword heuristics"]
    RIDs --> Classify["classify_group"]
    Keywords --> Classify
    PrimaryRIDs --> Perms["Permission flags"]
    Classify --> Perms
    Perms --> Risk["Weighted risk score<br/>capped at 100"]
    Perms --> MITRE["Primary ATT&CK label<br/>implementation priority order"]
    SPN["servicePrincipalName +<br/>non-computer evidence"] --> Alerts["Kerberoasting alert detector"]
    Perms --> Alerts
    MemberOfCount["memberOf count >= 10"] --> Alerts
    Risk --> Output["Findings for operator review"]
    MITRE --> Output
    Alerts --> Output
```

The output is a triage ordering, not effective-access proof. See [ADR 0004](adr/0004-group-heuristics-are-review-leads.md) and the [risk interpretation table](USAGE.md#interpret-the-risk-score).

## Lantern target component model

```mermaid
flowchart LR
    LDAP[("LDAP/LDAPS directory")]
    LDIF["Offline LDIF/testdata"]
    Collect["internal/collect"]
    Graph["internal/graph + pkg/graph<br/>nodes and typed edges"]
    Analyze["internal/analyze<br/>risk, paths, ATT&CK"]
    Emit["internal/output<br/>stable JSON/CSV/text"]
    CLI["cmd/lantern<br/>scriptable CLI"]
    TUI["cmd/lantern-tui<br/>interactive explorer"]
    Serve["lantern serve<br/>planned local HTTP/JSON API"]
    Consumers["CI gates, harness,<br/>research tooling"]

    LDAP --> Collect
    LDIF --> Collect
    Collect --> Graph
    Graph --> Analyze
    Analyze --> Emit
    Emit --> CLI
    Graph --> TUI
    Graph --> Serve
    CLI --> Consumers
    Serve --> Consumers
```

This component model is planned, not implemented. The current repository has no `cmd/lantern/`, no `go.mod`, and no public graph package. See [ADR 0002](adr/0002-lantern-go-composable-pipeline.md) and the [migration path](../ARCHITECTURE.md#3-migration-path).

## Documentation truth model

```mermaid
flowchart TD
    Measure["Measured CLI behavior<br/>make test + command execution"] --> Source["Source and headers"]
    Source --> Current["Current docs<br/>USAGE / CLI_REFERENCE / OPERATOR"]
    Current --> ADR["ADRs"]
    ADR --> Target["Target design<br/>ARCHITECTURE Lantern sections"]
    Target --> Roadmap["ROADMAP work horizons"]
    Wiki["Historical wiki + README_v1.0"] -. superseded for current behavior .-> Current
```

Use this diagram when deciding which page to update after a code change. Behavior changes first require measured verification, then current-doc updates; target changes require ADR or roadmap updates; historical pages stay historical unless the operator directs cleanup.
