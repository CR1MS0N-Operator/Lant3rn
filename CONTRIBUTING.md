# Contributing to Lantern (ACLGuard)

Thanks for contributing. The working baseline is C (v2.0.0 "Purple"); the Lantern Go rewrite is planned. Start with the [usage guide](docs/USAGE.md) for the working CLI, and keep documentation clear about current versus target behavior.

## Development setup

### Go (demo recorder; planned Lantern rewrite)

There is no Go module or `cmd/lantern/` implementation in this baseline. Do not run application-wide Go build/test commands until those sources exist. The standalone documentation demo recorder is `scripts/record_demo.go`; use the file-scoped checks in [Branches and PRs](#branches-and-prs) when changing it. See [ARCHITECTURE.md](ARCHITECTURE.md#2-lantern-go-target) for the target design: stdlib-first, with `github.com/go-ldap/ldap/v3` as the planned LDAP dependency.

### C (current baseline)

```bash
# Arch
sudo pacman -S base-devel libldap json-c

# Ubuntu/Debian
sudo apt install build-essential libldap2-dev libjson-c-dev python3

make clean && make
```

## Building and testing

```bash
# Build
make clean && make

# Offline smoke test (mock mode, no AD required)
make test            # runs the C regression tests + tests/smoke_test.sh + tests/ldap_smoke_test.sh
./tests/smoke_test.sh

# Live smoke test (requires ACLGUARD_* env vars; skips otherwise)
./tests/ldap_smoke_test.sh

# Demo
./scripts/demo_mock.sh
```

Run `make test` before every commit. If you change LDAP or output logic, also run the live smoke test against a lab domain.

## CI

The checked-in workflows run on pull requests and pushes to `main`:

| Workflow | Checks |
| --- | --- |
| [Lint Commits](.github/workflows/commitlint.yml) | Shared Conventional Commits check |
| [CI](.github/workflows/ci.yml) | C build, `make test`, and ASan/UBSan compilation |
| [Security Scan](.github/workflows/security-scan.yml) | Deterministic estate `secscan` rules; see [docs/SECURITY_SCANNING.md](docs/SECURITY_SCANNING.md) |

The live LDAP test skips without connection settings. The sanitizer step compiles an instrumented binary; it does not run that binary. The checked-in CI currently does not invoke the Go toolchain or validate the standalone demo recorder; that docs-verification gap is tracked in the roadmap. Run the build and smoke tests locally before submitting changes; Python 3 is required for the smoke test's synthetic alert simulation.

## Code style

### Go

- `gofmt`/`gofumpt` clean, `go vet` clean, no lint suppressions without a comment.
- Errors are values: wrap with `fmt.Errorf("...: %w", err)`; never swallow errors silently.
- Package layout follows the [ARCHITECTURE.md](ARCHITECTURE.md) structure (`internal/collect`, `internal/graph`, ...).
- Public types (graph nodes/edges, findings) live in `pkg/graph` — they are the integration contract.

### C

- `gcc -Wall -Wextra -pedantic` clean.
- Manual memory management: every `malloc`/`strdup` has a matching free path; use `strndup`/`snprintf` for bounds safety.
- No new global state; pass structs explicitly.

### Shell

- `set -euo pipefail` at the top of every script.
- `shellcheck` clean.

## Commit conventions

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
docs: add integration targets for NightForge harness
fix: free ADUser struct fields on export path
feat(collect): add LDAP pagination
```

- **Micro-commits**: one logical change per commit (one doc, one fix, one feature). No mixed-purpose commits.
- Subject ≤ 72 chars, imperative mood, no trailing period.
- Body explains *why* when the subject isn't enough.
- Do not push without explicit approval.

## Branches and PRs

1. Create a feature branch from `main` (`git checkout -b feat/<name>`).
2. Make micro-commits.
3. Verify the current baseline: `make clean && make && make test`. When the demo recorder changes, also run `gofmt -w scripts/record_demo.go`, `go vet scripts/record_demo.go`, and `go run scripts/record_demo.go --no-build --print-sha256`. Add application-wide Go checks only once `cmd/` exists.
4. Review the diff (e.g. `hunk diff`) before committing/PRing.
5. Open a PR against `main` with a summary of what changed and verification evidence.

## Documentation updates

- Start from [docs/README.md](docs/README.md), the in-repo wiki index and truth hierarchy.
- Update operator-facing docs when commands, flags, output shape, security posture, or test behavior changes: `README.md`, `docs/USAGE.md`, `docs/CLI_REFERENCE.md`, `docs/OPERATOR.md`, and `SECURITY.md` as applicable.
- Update architecture decision records when a boundary or tradeoff changes; do not use ADRs to claim planned behavior is implemented.
- Keep `ROADMAP.md` grounded in current repository gaps. Remove or rewrite items in the same PR series when they land.
- Regenerate `assets/demo/lant3rn-cli-demo.gif` with `go run scripts/record_demo.go` when the demo scenario or visible CLI output changes.
- Verify command examples against the real binary and run `make test` before opening the PR. Do not use emojis in new docs.

## Scope guardrails

- **Documentation-only changes** are welcome and expected to stay documentation-only; demo recorder scripts and documentation assets count as supporting docs, not application code.
- Do not delete the demo layer (mock scripts, `README_v1.0.md`, `data/mock/`) — separate cleanup pass, operator-owned.
- Do not rename the repository or the `ACLGuard` identifiers — separate operator action.
- Preserve the existing code structure; the rewrite replaces internals, not layout.

## Reporting issues

- Bugs: include the command run, environment, and the exact output.
- Security findings: do **not** file a public issue — follow [SECURITY.md](SECURITY.md).
