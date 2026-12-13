# 0007: Protect terminal and spreadsheet consumers without altering JSON evidence

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

Directory-controlled values can contain terminal control characters that manipulate an operator's screen. They can also begin with spreadsheet formula triggers, creating CSV injection risk when exported data is opened in desktop spreadsheet applications.

At the same time, machine-readable output should preserve exact values. Escaping or transforming JSON evidence would make automation unable to distinguish original directory data from presentation-safe data.

## Decision

Use separate protections per consumer:

- **Terminal text output:** escape control characters in directory-derived and external-alert fields before printing. An ESC byte appears as the literal text `\x1b`.
- **CSV export:** quote text fields as RFC 4180 describes, double embedded quotes, and prepend a protective apostrophe to values that spreadsheet applications could interpret as formulas, including whitespace-prefixed formulas.
- **JSON output and JSON export:** preserve values without terminal escaping or spreadsheet transformation.

## Consequences

- Operators are less exposed to terminal escape injection in live text output.
- Spreadsheet consumers are less exposed to formula execution from exported fields.
- Plain CSV readers retain the protective apostrophe as part of the value, so CSV is not an exact evidence format for those fields.
- Text output can be ambiguous when original data literally contains sequences such as `\x1b`; exact analysis must use JSON.
- JSON consumers must apply their own presentation-layer escaping rather than assuming values are safe to render.

## Implementation anchors

- Terminal escaping: `src/term_escape.c` and its uses in `src/main.c` / `src/ldap_insights.c`
- Terminal escaping regression coverage: `tests/term_escape_test.c`
- CSV quoting and formula protection: `src/export.c`
- CSV regression coverage: `tests/csv_export_test.c`
- Operator guidance: [USAGE.md](../USAGE.md#json-and-legacy-exports) and [CLI_REFERENCE.md](../CLI_REFERENCE.md#output-contract)

## Alternatives considered

- **Sanitize all output formats identically:** rejected because exact machine-readable evidence and safe human presentation have different requirements.
- **Do no CSV protection and document spreadsheet risk only:** rejected because opening CSV in a spreadsheet is a common operator behavior and the protective transform is narrow.
- **Strip unexpected characters from directory data:** rejected because it destroys evidence and hides malformed or suspicious input.
