# 0005: Keep fixture-backed mock mode for offline demos and smoke tests

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

Live LDAP demos require a directory, network path, and credentials. They expose real or realistic directory data and are unsuitable for documentation, CI, or quick evaluation. The repository already carries synthetic JSON fixtures under `data/mock/`, a `--mock` command path in `src/mock.c`, a scripted demo, and an offline smoke test.

Mock output is not produced by the live `ADUser` collection and analysis pipeline. Treating it as validation of detection accuracy would overstate what it proves.

## Decision

Keep fixture-backed mock mode as the supported offline demo and smoke-test surface. It must require no LDAP server, credentials, or network access. Documentation and demo recordings should use it by default.

Mock mode demonstrates command dispatch, fixture parsing, output shape, and operator workflow. It is not evidence of LDAP connectivity, detection accuracy, performance, or real permission analysis.

Preserve the demo layer (`scripts/demo_mock.sh`, `data/mock/`, and related documentation) unless the operator explicitly approves a cleanup pass.

## Consequences

- Evaluators can inspect the CLI safely before creating a lab.
- CI can validate output shape without secrets.
- Documentation recordings can be reproducible and free of live directory data.
- The demo recorder is a Go standard-library helper (`scripts/record_demo.go`), consistent with the repository language policy for first-party tools and avoiding host font/rendering dependencies.
- Fixture drift is a risk; fixture changes must be visible in review.
- `scripts/simulate_kerberoasting.py` intentionally rewrites parts of the alert/status fixtures during the smoke test, so doc-only work must inspect and avoid committing incidental fixture diffs.
- A separate fixture-driven test path is still needed if the project wants offline validation of the real `ADUser` analysis pipeline; that gap is tracked in the roadmap.

## Implementation anchors

- Fixture loading and mock subcommands: `src/mock.c`
- Synthetic fixture data: `data/mock/`
- Scripted demo: `scripts/demo_mock.sh`
- Demo recorder: `scripts/record_demo.go`
- Offline smoke test: `tests/smoke_test.sh`
- Fixture simulation: `scripts/simulate_kerberoasting.py`

## Alternatives considered

- **Record live LDAP output for documentation:** rejected because it requires credentials and risks publishing directory data.
- **Remove mock mode once the Go rewrite exists:** rejected as a direction; the target design explicitly keeps mock mode with offline fixtures.
- **Use mock output as detection-accuracy validation:** rejected because the fixtures bypass live collection and analysis.
