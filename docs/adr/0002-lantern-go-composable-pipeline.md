# 0002: Build Lantern as a Go composable pipeline

- Status: Accepted
- Implementation: Target, not present in the current tree
- Date: 2026-12-13

## Context

The current C baseline is a single-purpose audit CLI with LDAP collection, heuristic analysis, presentation output, and legacy exports coupled in one binary. The desired Lantern system needs both a scriptable CLI and an interactive TUI, a queryable permission graph, deterministic output, and integration contracts for surrounding operator tooling.

The operator language policy in `AGENTS.md` classifies this repository as a tool and directs first-party tools toward Go, standard-library first. The policy does not itself implement the system or make the target available.

## Decision

Design the Lantern rewrite as a Go implementation with a composable pipeline:

```text
collect → graph → analyze → emit
```

Planned package boundaries are `internal/collect`, `internal/graph`, `internal/analyze`, `internal/output`, `internal/config`, and `internal/pipeline`, with public graph types under `pkg/graph`. The CLI and TUI are separate surfaces over the same core. The design is stdlib-first with `github.com/go-ldap/ldap/v3` as the planned LDAP dependency.

## Consequences

- Collection fixtures, graph construction, scoring, and emitters can be tested independently.
- The CLI and TUI cannot drift into separate analysis implementations.
- Integration consumers can depend on public graph/finding types rather than parsing terminal output.
- The migration must preserve a mock/offline mode with the same contract as live mode.
- No current operator documentation may claim these packages or commands exist before implementation lands.

## Implementation anchors

- Target package layout: `ARCHITECTURE.md`, section “Lantern Go target”
- Target graph model and finding schema: `ARCHITECTURE.md`, sections “Graph model” and “Integration contracts”
- Migration sequence: `ARCHITECTURE.md`, section “Migration path”
- Language policy: `AGENTS.md`

## Alternatives considered

- **Keep extending the C baseline:** rejected as the strategic direction, while C maintenance continues under ADR 0001.
- **Implement the TUI before graph/query contracts:** rejected because it would duplicate presentation logic before the reusable model exists.
- **Use a database-backed graph first:** deferred; the target starts with an in-memory scan graph plus JSON export, keeping the tool small and inspectable.
