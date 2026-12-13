# Lantern (ACLGuard) Wiki

Welcome to the documentation wiki for **Lantern**, the codename for the next generation of ACLGuard. The repository currently ships the **C v2.0.0 "Purple"** baseline; the Lantern Go rewrite is planned, not a second working binary.

The current operational documentation lives in the repository root and `docs/`:

- [README](../README.md) — project overview and quick start
- [Documentation wiki index](../docs/README.md) — canonical in-repo documentation map and truth hierarchy
- [Usage guide](../docs/USAGE.md) — build, configuration, CLI, exports, alert evidence, and risk scoring
- [CLI reference](../docs/CLI_REFERENCE.md) — exact flags, output shapes, exit behavior, and compatibility notes
- [Operator runbook](../docs/OPERATOR.md) — preflight, live collection, triage, evidence handling, and troubleshooting
- [Demo guide](../docs/DEMO.md) — reproducible offline terminal recording
- [GOAD lab runbook](../docs/GOAD_LAB.md) — current disposable Active Directory lab instructions
- [Root architecture](../ARCHITECTURE.md) — current C data flow and the planned Lantern Go target
- [Security policy](../SECURITY.md) — credential and engagement-data boundaries

Several pages in this wiki are preserved from the v1.0-era documentation. Treat pages marked legacy as historical context; where they differ from the usage guide or source code, the current documentation and code win.

## Wiki pages

### Getting started

- [Getting Started Guide](Getting-Started.md) — current build and first-run path
- [Beginners Guide](BEGINNERS_GUIDE.md) — Active Directory and permission concepts for newcomers
- [Lab Setup Guide](Lab-Setup-Guide.md) — legacy manual lab notes; use the GOAD runbook for the current lab path

### Technical documentation

- [Architecture Overview](ARCHITECTURE.md) — legacy C v1.0 architecture notes; the [root architecture](../ARCHITECTURE.md) is current
- [ACL Concepts Explained](ACL-Concepts-Explained.md) — Active Directory permission concepts behind the heuristics
- [Development Log](Development-Log.md) — project development history

### Advanced topics

- [White Paper](WHITE_PAPER.md) — placeholder

## What ships today

ACLGuard queries directory users over LDAP, completes ranged `memberOf` retrieval, evaluates direct group memberships and privileged primary-group RIDs, and reports weighted risk signals with MITRE ATT&CK labels. Live user search is paged and fail-closed: incomplete search results or incomplete group-membership retrieval are errors, not a clean partial audit.

Current limitations are explicit:

- Direct and primary group memberships only; no nested-group or cross-domain path resolution
- Group-name/SID evidence and keyword heuristics, not raw DACL/ACE parsing or proof of effective permissions
- TLS-protected LDAP simple bind in the C baseline; GSSAPI is a planned Lantern feature
- Planned Go graph, TUI, deterministic output contract, and integration API are not implemented yet

## Quick start

```bash
make clean && make
./aclguard --mock status
./aclguard --mock alerts --recent --json
```

Mock mode reads synthetic fixtures from `data/mock/` and requires neither a directory nor credentials. For a live lab, follow the [usage guide](../docs/USAGE.md) and use a dedicated read-only bind account.

## Security

ACLGuard is read-only and only for systems you own or are authorized to assess. Live LDAP traffic uses LDAPS or mandatory StartTLS with certificate verification; a connection that cannot negotiate TLS fails before binding. Scan output contains sensitive directory intelligence. See [SECURITY.md](../SECURITY.md) before using or publishing it.

## Support

- Bugs: GitHub issues with the command, environment, and exact output
- Security findings: private disclosure through [SECURITY.md](../SECURITY.md)
- Contributions: [CONTRIBUTING.md](../CONTRIBUTING.md)
