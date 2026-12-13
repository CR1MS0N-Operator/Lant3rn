# Architecture decision records

These ADRs record decisions that constrain Lant3rn's implementation, documentation, and roadmap. They are grounded in the repository state on `main`; an ADR marked **implemented** describes behavior present in the C baseline, while one marked **target** describes an approved direction that is not yet code.

ADRs are not a substitute for the operator docs. Read the [documentation index](../README.md) first when you need commands or procedures.

## Index

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-c-purple-remains-supported-baseline.md) | Keep C v2.0.0 “Purple” as the supported baseline until a Go drop-in replacement passes parity checks | Accepted, implemented |
| [0002](0002-lantern-go-composable-pipeline.md) | Build Lantern as a Go CLI/TUI over a composable collect → graph → analyze → emit pipeline | Accepted, target |
| [0003](0003-fail-closed-ldap-evidence.md) | Fail closed when LDAP paging or ranged membership evidence is incomplete | Accepted, implemented |
| [0004](0004-group-heuristics-are-review-leads.md) | Treat group/SID/primary-group heuristics as review leads, not effective-access proof | Accepted, implemented |
| [0005](0005-mock-fixtures-for-offline-demo.md) | Keep fixture-backed mock mode as the safe offline demo and smoke-test surface | Accepted, implemented |
| [0006](0006-json-subcommands-over-legacy-exports.md) | Prefer subcommand JSON for automation; keep legacy exports deprecated compatibility only | Accepted, implemented |
| [0007](0007-protect-terminal-and-spreadsheet-consumers.md) | Escape terminal control characters in text output and neutralize spreadsheet formulas in CSV while preserving exact JSON values | Accepted, implemented |

## Format

Use this structure for a new ADR:

```markdown
# NNNN: Short decision title

- Status: Proposed | Accepted | Superseded | Rejected
- Implementation: Current | Target | Partially implemented
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
## Implementation anchors
## Alternatives considered
```

Keep ADRs scoped and factual. Do not use an ADR to claim that planned behavior already exists; link the roadmap item that will implement it instead.
