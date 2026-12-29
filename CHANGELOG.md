# Changelog

All notable changes to Lantern (ACLGuard). Format follows [Keep a Changelog](https://keepachangelog.com/); versioning is semantic. Commit hashes reference `main`.

## [Unreleased]

### Documentation

- Added an in-repo documentation wiki index, detailed CLI reference, operator runbook, architecture decision records, visual diagrams, scoped roadmap, and a reproducible mock-mode terminal recording embedded in the README
- Documented exact group/SID/keyword evidence, current `isPrivileged` alert semantics, CLI parser compatibility notes, and legacy export constraints
- Corrected integration documentation for the active `azrael-security` publishing target, current C4 provider scope, NightForge `harnessd` positioning, and V3IL mesh-addressing OPSEC

### Added

- Deterministic estate `secscan` coverage in CI, with repository configuration and security-scanning documentation

### Fixed

- LDAP simple bind now requires transport encryption: `ldaps://` or mandatory StartTLS on `ldap://`, with a trusted certificate and matching subject alternative name (SAN), a TLS 1.2 minimum before credentials are sent, and failover past endpoints that negotiate weaker TLS
- Legacy JSON/CSV exports are now written owner-only and opened without following symlinks where supported; export open/write failures now make the legacy CLI exit non-zero without destroying an existing report
- A directory server closing a connection mid-write now produces an LDAP error instead of terminating the audit with `SIGPIPE`
- LDAP user search now uses the paged results control (RFC 2696) and binds as LDAPv3; size-limit, time-limit and other incomplete searches exit non-zero instead of falling back to a base-scope search that reported an empty, clean audit
- LDAP permission analysis now evaluates every `memberOf` value, well-known privileged `primaryGroupID` RIDs, and ranged `memberOf` retrieval; incomplete membership collection fails closed instead of reporting a partial audit
- Legacy CSV export now quotes text fields and prefixes values that spreadsheet applications could interpret as formulas, including whitespace-prefixed values, with a protective apostrophe
- Live LDAP alerts now use directory evidence: Kerberoasting alerts require `servicePrincipalName` on a non-computer account, and the enumeration detector counts `memberOf` values rather than commas inside group DNs
- Legacy report and `alerts --recent` text output now escape control characters in directory-derived and external-alert fields (`\x1b` instead of a raw ESC); the escaping affects terminal output only, not CSV/JSON export contents
- Group classification parses each `memberOf` value as a DN and matches only the group CN, case-insensitively; OU and DC components no longer set permission flags or add weight. Built-in privileged groups match by well-known SID on Active Directory, and DnsAdmins, Key Admins, Enterprise Key Admins and Cert Publishers are now flagged

### Planned (Lantern — Go rewrite)

- Go implementation: single static binary, stdlib-first, `internal/{collect,graph,analyze,output,config,pipeline}` layout
- Permission graph model: `User`/`Group`/`Computer`/`OU` nodes with typed edges (`MemberOf`, `ForceChangePassword`, `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `AllExtendedRights`, `HasSession`)
- CLI + TUI surfaces over one core; `--format json` with stable, diff-friendly output
- ACE/DACL parsing and transitive privilege path resolution (beyond group-membership heuristics)
- GSSAPI/SASL authentication for LDAP; transport encryption is already enforced in the C baseline
- Graph/JSON export contracts for external tooling

## [2.0.0] — 2026-06-21

Current baseline (C, codename "Purple").

### Fixed
- Memory leaks: `ADUser` struct fields now freed (`37b98ac`)
- Hardcoded DN, missing NULL checks; removed dead `risk_engine` code (`f50958a`)
- Duplicated `handle_legacy()` logic deduplicated (`37b98ac`)

### Changed
- README overhaul with MITRE ATT&CK mapping and wiki filename fixes (`053cf55`)

## [1.1.0] — 2026-02-08

Development snapshot.

### Added
- Mock fixtures (`data/mock/`) and offline `--mock` mode for all subcommands
- LDAP insights subcommands: `status`, `alerts --recent`, `correlate --attack`, `analyze --incident`, `metrics` (`6b8a7c4`)
- Tests updated for the new CLI surface (`6b8a7c4`)

### Changed
- README revised for project update (`905bf5b`)

## [1.0.0] — 2025-09-09

First release — complete cybersecurity tool (`6b298d9`).

### Added
- LDAP connectivity and user enumeration (`66fd97d`, 2025-08-05)
- Permission analysis and risk scoring engine (`e051e20`, 2025-08-08)
- CSV and JSON export (`4cea112`, 2025-08-12)
- CLI interface and user experience enhancements (`1fea774`, 2025-08-15)
- Comprehensive testing and validation (`349de4b`, 2025-08-20)
- Comprehensive documentation and guides (`24a79d1`, 2025-08-25)
- Final testing, polish, and v1.0 preparation (`7442e70`, 2025-08-30)

### Changed
- README revised with output section and disclaimer (`4c2f834`, `f08ba71`, 2025-12-13)

## Development history (pre-release)

- `10a3484` — 2025-07-31: initial commit, project setup
- `66fd97d` — 2025-08-05: LDAP connectivity and user fetching
- `e051e20` — 2025-08-08: permission analysis and risk scoring engine
- `4cea112` — 2025-08-12: CSV/JSON export
- `1fea774` — 2025-08-15: CLI enhancements
- `349de4b` — 2025-08-20: testing and validation
- `24a79d1` — 2025-08-25: documentation and guides
- `7442e70` — 2025-08-30: final testing, polish
