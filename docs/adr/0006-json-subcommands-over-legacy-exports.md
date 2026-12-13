# 0006: Prefer subcommand JSON over legacy exports

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

The C CLI has two output families:

1. Subcommand JSON envelopes emitted by `status`, `alerts`, `correlate`, `analyze`, and `metrics`.
2. A legacy terminal report with optional per-user JSON/CSV file export through `--export-json` and `--export-csv`.

The legacy path predates the subcommand interface. It always queries live LDAP, prints a long terminal report, uses fixed default filenames, and currently rejects filename arguments because the top-level parser treats the filename as a positional subcommand. Export helper failures are also not propagated as a distinct nonzero export status.

The planned Lantern target requires stable, diff-friendly machine output. The current C subcommand JSON does not yet provide a versioned schema or deterministic live bytes, but it is closer to the intended automation interface than the legacy report.

## Decision

Prefer subcommand `--json` output for new automation. Keep `--export-json` and `--export-csv` only as deprecated compatibility behavior until the migration or an explicit parser/design decision replaces them.

Documentation must show bare legacy flags only, explain the default filenames, and avoid presenting legacy exports as stable integration contracts.

## Consequences

- Operators can still consume older exports, but new tooling should parse subcommand JSON.
- The fixed-filename behavior is documented rather than silently depended on.
- The CLI parser mismatch remains visible as a real repository gap in the roadmap: either implement filename support correctly or remove it from the advertised grammar.
- A future output schema/versioning decision is required before downstream contracts can be considered stable.

## Implementation anchors

- Legacy argument parsing and deprecation warning: `handle_legacy` and `main` in `src/main.c`
- Subcommand dispatch: `main` in `src/main.c`
- Export file shapes: `src/export.c`
- Usage text: `print_usage` in `src/main.c`
- CLI behavior reference: [CLI_REFERENCE.md](../CLI_REFERENCE.md)

## Alternatives considered

- **Remove legacy exports immediately:** deferred because they remain a compatibility surface and repository guardrails avoid unrelated behavior removal in docs-only work.
- **Document filename arguments as working:** rejected because the current dispatcher rejects them; the discrepancy is verified behavior, not a documentation preference.
- **Build long-term automation on terminal text:** rejected because terminal output is operator-facing and intentionally escaped for safety.
