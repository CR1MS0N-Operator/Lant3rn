# Lant3rn roadmap

Scoped roadmap for **Lantern (ACLGuard)**. It is grounded in the repository's current gaps rather than aspirational feature slogans. The roadmap does not promise dates; work lands through reviewed pull requests on `main`.

## Current baseline truth

The repository currently ships the C v2.0.0 “Purple” CLI. It provides read-only LDAP user collection, fail-closed paged/ranged membership retrieval, group/SID/primary-group heuristics, weighted risk scoring, ATT&CK labels, subcommand JSON, deprecated legacy exports, fixture-backed mock mode, regression tests, and offline smoke coverage.

The Lantern Go implementation, permission graph, TUI, ACE/DACL parsing, transitive paths, stable integration schema, and `lantern serve` API are planned, not implemented.

## Prioritization principles

1. **Operator safety first:** credential transport, data handling, fail-closed evidence, and accurate claims outrank features.
2. **Correctness before expansion:** finish retrieval, parser, schema, and test gaps before building graph/TUI surfaces.
3. **Contracts before consumers:** stable output and fixture/test contracts come before NightForge/C4/V3IL automation.
4. **Parity before replacement:** the Go rewrite does not become the supported path until it matches the current CLI contract and passes equivalent tests.
5. **Docs stay executable:** documented commands are verified against the real binary; planned behavior remains visibly planned.

## Horizon 0 — active review queue to reconcile first

These items are not complete on `main` at the time this roadmap was written. Re-check current PR state before planning around them.

| Workstream | Why it matters | Evidence/gap | Exit condition |
| --- | --- | --- | --- |
| LDAP transport hardening | Current `main` only warns that plain `ldap://` simple bind exposes credentials. | Open review work includes TLS-required transport changes in PR [#30](https://github.com/CR1MS0N-Operator/Lant3rn/pull/30) and broader security hardening in PR [#31](https://github.com/CR1MS0N-Operator/Lant3rn/pull/31). | One transport approach is merged or superseded; README, usage, operator docs, threat/security docs, and tests reflect the merged behavior. |
| Dependency/workflow hygiene | CI dependencies should remain pinned and reviewed. | Dependabot PR [#27](https://github.com/CR1MS0N-Operator/Lant3rn/pull/27) updates the checkout action. | Merge, supersede, or close with a documented decision. |

## Horizon 1 — near-term correctness and operator trust

These are small, high-value corrections on the current C baseline. They are prerequisites for treating current output as a reliable compatibility contract.

| Workstream | Grounded gap | Proposed scope | Exit condition |
| --- | --- | --- | --- |
| Resolve legacy export filename mismatch | `print_usage()` advertises optional filenames, but `main.c` treats a filename as the first positional subcommand and rejects it. | Either implement filename parsing intentionally or remove filename grammar and compatibility surface explicitly. Add regression tests either way. | CLI help, implementation, tests, and docs agree; no hidden positional parsing surprise. |
| Harden CLI argument validation | Unknown dash-prefixed flags are currently ignored when a valid subcommand exists, and extra positional tokens are not consistently rejected. | Define exact parser behavior, reject unknown flags/tokens with usage errors, keep global flag placement compatibility only if intentional. | Typos fail visibly; parser tests cover valid and invalid forms. |
| Propagate export failures | `export_to_csv`/`export_to_json` return `void`; legacy flow can finish success-shaped even when file creation fails. | Return errors and exit nonzero when requested exports cannot be written. | Regression test proves unwritable output paths fail nonzero. |
| Define `isPrivileged` semantics | The struct comment says “Any privileged group membership,” but the implementation sets the rollup only for admin, password-reset, and ACL-modification evidence; service, delegation, and secret signals do not affect it or the corresponding alert. | Decide whether the rollup means alert-worthy built-in/operator groups or all classified privilege signals; update code, tests, and docs together. | `isPrivileged` meaning is explicit, regression-tested, and no longer contradicts operator documentation. |
| Clarify and version subcommand JSON | Subcommand JSON is preferred but has no schema version or stability statement; live bytes vary by design. | Document current schema fields per command; add a schema/version decision before downstream automation depends on it. | JSON schema decision ADR plus tests for required keys and types. |
| Live lab validation evidence | `tests/ldap_smoke_test.sh` skips in normal CI because credentials are absent. | Keep secrets out of CI, but define a repeatable authorized lab validation checklist and record redacted evidence for major LDAP changes. | LDAP-affecting PRs include live-lab evidence or an explicit not-run reason. |
| Transport decision follow-through | Depending on the Horizon 0 merge, docs may still describe pre-TLS behavior. | Reconcile all operator/security/lab docs and examples with the merged transport behavior. | No document recommends unprotected production use; exceptions are explicit and scoped. |

## Horizon 2 — pre-rewrite foundations

These items make the current behavior easier to test and migrate without committing to the full Lantern surface yet.

| Workstream | Grounded gap | Proposed scope | Exit condition |
| --- | --- | --- | --- |
| Offline analysis fixtures | `--mock` bypasses the `ADUser` collection/analysis pipeline entirely. | Add fixture-driven unit/golden tests that construct `ADUser` inputs and verify classification, risk, alerts, incidents, and metrics. | Core analysis behavior can be regression-tested offline without LDAP. |
| Deterministic output design | Live output includes scan timestamps and elapsed timings; stable diff-friendly output is only a target property. | Separate volatile measurement fields from stable finding identity/content; decide canonical ordering and schema. | A documented normalization or stable-output mode exists before downstream diff automation. |
| Output schema compatibility tests | Smoke tests grep for a few keys but do not validate full shapes. | Add JSON parsing assertions for each mock/live-output envelope using the implementation language's test constraints. | CI fails when a documented key/type disappears unintentionally. |
| Demo/docs verification | CI builds and tests C code but does not validate documentation links, command examples, or the demo asset. | Add a docs check script or CI step for Markdown links, demo regeneration reproducibility, and command smoke coverage. | Docs regressions are caught before review. |
| LDAP integration test harness | There is no committed lightweight directory harness for end-to-end collection tests. | Evaluate a local OpenLDAP fixture harness that exercises paging/ranged attributes without AD claims; keep AD-specific behavior in lab validation. | CI or a documented local target exercises real LDAP protocol paths safely. |
| Integration contract design | NightForge/C4/V3IL/research integrations are narrative and planned, not schema-backed. | Write versioned JSON findings/graph contract drafts with producers, consumers, sensitivity, and stability rules. | At least one consumer can implement against a reviewed contract without parsing terminal output. |
| Resolve Go LDAP dependency policy | `AGENTS.md` directs first-party tools toward Go standard library only, while the current target architecture names `go-ldap/ldap/v3` as the one external dependency. | Decide explicitly whether Lantern implements the needed LDAP subset over the standard library, receives a documented dependency exception, or changes the target design; record the result in an ADR before `cmd/lantern/` starts. | Language policy, architecture, ADR, and implementation plan agree; no undeclared dependency exception. |

## Horizon 3 — Lantern Go rewrite

Sequence follows the migration path in [ARCHITECTURE.md](ARCHITECTURE.md#3-migration-path). Do not present these items as available until code lands.

| Step | Deliverable | Dependency | Acceptance boundary |
| --- | --- | --- | --- |
| 1 | `internal/collect` LDAP collection | Go module, LDAP dependency decision | Collects equivalent user attributes with fail-closed paging/ranged behavior in tests. |
| 2 | `internal/graph` and public graph types | Step 1 | Direct nodes/edges represented deterministically; public types documented. |
| 3 | `internal/analyze` parity | Steps 1-2 | Current risk weights, matching behavior, ATT&CK labels, and caveats reproduced with golden tests. |
| 4 | Drop-in CLI parity | Steps 1-3 | Existing subcommands, flags, mock mode, JSON shapes or documented migration mapping pass parity tests. |
| 5 | Graph export and query | Step 2 | Stable graph JSON contract and query behavior tested offline. |
| 6 | TUI | Step 5 | Interactive exploration uses the same graph core; no separate scoring implementation. |
| 7 | Local HTTP/JSON API | Step 5 | `lantern serve` contract documented, tested, and marked local-only unless explicitly expanded. |

The C baseline remains supported until step 4 passes parity, per [ADR 0001](docs/adr/0001-c-purple-remains-supported-baseline.md).

## Horizon 4 — documentation and media expansion

The embedded mock CLI demo is the first reusable media asset. Additional media should be purposeful rather than decorative.

| Asset | Scope | Production rule |
| --- | --- | --- |
| Architecture walkthrough video/GIF | Current collection, fail-closed gates, heuristic boundary, target pipeline | Use diagrams plus narration/text; distinguish current and target. |
| Offline operator walkthrough | Build, mock demo, JSON capture, interpretation, cleanup | Mock mode only; reproducible script. |
| GOAD lab walkthrough | Authorized lab setup and live smoke validation | Redact real values; never include reusable credentials; follow SECURITY.md. |
| Migration explainer | Why C remains supported, how Go parity is gated, what consumers should expect | Update after each migration milestone. |

## Explicit non-goals for the current baseline

These are not small fixes and should not be smuggled into corrective PRs:

- automatic remediation or directory writes;
- exploitation of identified paths;
- nested-group or cross-domain path resolution in C;
- raw DACL/ACE effective-rights analysis in C;
- Entra ID support;
- multi-forest inventory;
- a database-backed graph;
- public remote API service;
- repository/binary rename without operator direction.

## Review cadence

Revisit this roadmap after any of these events:

- transport hardening or another security PR merges;
- the legacy export parser decision lands;
- the first Go module or `cmd/lantern/` appears;
- a downstream integration consumer starts implementation;
- a roadmap item is discovered to be already fixed, invalid, or superseded.

When an item lands, remove or rewrite it in the same PR series rather than leaving completed work listed as future work.
