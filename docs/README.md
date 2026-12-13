# Lantern documentation wiki

This is the canonical in-repo documentation index for **Lantern (ACLGuard)**. Use it to choose the right document before trusting a command example, copying output into automation, or planning new work.

The repository currently ships the **C v2.0.0 “Purple”** CLI. **Lantern** is the codename for the planned Go rewrite. Documents must keep those two layers separate: current behavior is what the C binary does today; target behavior is design intent until code and tests land.

## Choose a path

| If you want to... | Start here | Then read |
| --- | --- | --- |
| Run the safe offline demo | [README quick start](../README.md#quick-start) and [demo guide](DEMO.md) | [Usage guide](USAGE.md) |
| Operate ACLGuard against a lab | [Operator runbook](OPERATOR.md) | [GOAD lab runbook](GOAD_LAB.md), [Security policy](../SECURITY.md) |
| Automate a command or parse output | [CLI reference](CLI_REFERENCE.md) | [Usage guide: JSON and legacy exports](USAGE.md#json-and-legacy-exports) |
| Understand the implementation | [Architecture](../ARCHITECTURE.md) | [Diagrams](DIAGRAMS.md), [ADRs](adr/README.md) |
| Understand risk findings | [Usage guide: interpret the risk score](USAGE.md#interpret-the-risk-score) | [ADR 0004](adr/0004-group-heuristics-are-review-leads.md) |
| Plan or prioritize work | [Roadmap](../ROADMAP.md) | [Architecture migration path](../ARCHITECTURE.md#3-migration-path) |
| Contribute documentation or code | [Contributing guide](../CONTRIBUTING.md) | [Agent guidance](../AGENTS.md) |
| Connect with adjacent projects | [Integration targets](INTEGRATIONS.md) | [Security policy](../SECURITY.md) |

## Documentation map

### Operator-facing documentation

| Document | Scope | Status |
| --- | --- | --- |
| [README](../README.md) | Project boundary, quick start, security warning, embedded demo | Current |
| [Usage guide](USAGE.md) | Build, mock mode, live configuration, exports, risk interpretation | Current |
| [CLI reference](CLI_REFERENCE.md) | Exact command grammar, flags, JSON shapes, exit behavior, compatibility notes | Current |
| [Operator runbook](OPERATOR.md) | End-to-end preflight, validation, live scan, evidence handling, troubleshooting | Current |
| [Demo guide](DEMO.md) | What the recorded demo shows and how to reproduce it byte-for-byte on a matching checkout | Current |
| [GOAD lab runbook](GOAD_LAB.md) | Disposable Active Directory lab setup and validation checks | Current |
| [Security policy](../SECURITY.md) | Credential handling, transport boundary, engagement data handling, disclosure | Current |

### Design and decision documentation

| Document | Scope | Status |
| --- | --- | --- |
| [Architecture](../ARCHITECTURE.md) | Current C baseline and explicitly marked Go target | Mixed: current plus planned |
| [Diagrams](DIAGRAMS.md) | Visual operator, data-boundary, analysis, and migration models | Mixed: current plus planned |
| [ADR index](adr/README.md) | Decisions that constrain implementation and documentation | Mixed: implemented plus target |
| [Roadmap](../ROADMAP.md) | Scoped work horizons grounded in repository gaps | Forward-looking |
| [Integration targets](INTEGRATIONS.md) | Planned relationships with NightForge, C4, V3IL, and Azrael Security research publication | Planned unless noted |
| [Changelog](../CHANGELOG.md) | Release history and unreleased behavior changes | Current record |

### Historical material

The [wiki source](../wiki/) and [README v1.0](../README_v1.0.md) are retained for project history. Some pages still contain useful beginner explanations, but they are not the canonical command reference. When they disagree with the current usage guide, CLI reference, source, or tests, the current material wins.

## Truth hierarchy

When documentation appears to conflict, resolve it in this order:

1. **Measured behavior** from the built binary and tests on the current commit.
2. **Source and headers**, especially `src/main.c` for CLI parsing, `src/ldap.c` for collection and analysis, `src/mock.c` for mock behavior, and `include/config.h` for version identity.
3. **Current docs**: usage, CLI reference, operator runbook, security policy, architecture sections marked as current.
4. **Target design**: architecture sections and ADRs explicitly marked as planned.
5. **Historical wiki and v1.0 README**.

Never copy a target-design command into operator documentation as though it works today. Mark planned capabilities as planned and link to the roadmap instead.

## Verification expectations for doc changes

A documentation change that mentions commands or output must be checked against the real CLI before review:

```bash
make clean && make
make test
./scripts/demo_mock.sh
```

`make test` runs the C regression tests, the offline mock smoke test, and the live LDAP smoke test. The live smoke test skips unless all four connection variables are configured; a skip is not evidence of a live directory connection. The offline smoke test runs the Kerberoasting fixture simulation and can rewrite fixture ordering or counts, so inspect `git diff -- data/mock/` before committing.

For changes to the recorded demo, regenerate and compare the asset:

```bash
go run scripts/record_demo.go --print-sha256
```

See [DEMO.md](DEMO.md) for dependency and reproducibility details.

## Writing rules

- State whether each behavior is **current**, **planned**, or **historical** in the same sentence or section heading.
- Do not use emojis in new documentation.
- Do not include real credentials, production domain names, live usernames, or unredacted directory output.
- Prefer exact commands that were run locally over illustrative commands that were not.
- Prefer links to canonical sections rather than copying long passages that can drift.
- Keep the demo layer (`scripts/demo_mock.sh`, `scripts/record_demo.go`, `data/mock/`, `README_v1.0.md`, and `wiki/`) intact unless the operator explicitly approves cleanup.
