# AGENTS.md

Guidance for AI coding agents working in this repository. Human contributors see [CONTRIBUTING.md](CONTRIBUTING.md).

## Project identity

- Codename **Lantern**; repository/product name remains **ACLGuard** until an operator-owned rename.
- Current implementation: **C v2.0.0 "Purple"**. The **Go rewrite (Lantern)** is planned and documented in [ARCHITECTURE.md](ARCHITECTURE.md) — do not assume Go code exists.
- Docs describe both layers. Keep the distinction honest: never present planned Lantern behavior as implemented.

## Language policy (operator rule, 2026-11-01, decision #289)

Only Rust, Go and C/C++ ship first-party software:

- **Big projects** — services, long-lived programs, substantial internal logic → **Rust**, as much as possible.
- **Tools and scripts** — first-party CLIs, gates, helpers → **Go**, standard library only.
- **C/C++** — only when a measurement shows a drastic difference; never a default, never a preference.

**Browser UI is the one scoped exception (decision #290).** TypeScript is permitted for code that runs
in a browser when an application genuinely needs a framework; services and APIs stay Rust/Go, and a
TypeScript/Node backend is a violation, not an application of the exception. Static/content sites are
content, not software.

**This repo is a tool (Go) — Lantern is a single-purpose Active Directory permission-audit CLI.** The planned Go rewrite matches this ruling; the current C v2.0.0 baseline is the legacy it replaces, so new C needs a measurement.

Authority: decision #289 and `~/Documents/ai-lab-vault/AGENTS.md` § "Language policy". Open point: existing shell glue is thin operator glue, not software, and stays until touched.

## Commands

```bash
# Build (C baseline)
make clean && make

# Tests — run before every commit
make test
./tests/smoke_test.sh            # offline, mock mode
./tests/ldap_smoke_test.sh       # live; skips without ACLGUARD_* env

# Offline demo
./scripts/demo_mock.sh

# Go (planned Lantern rewrite; only when cmd/ exists — see CONTRIBUTING.md for scripts/record_demo.go checks)
go build ./cmd/lantern/
go vet ./...
go test ./...
```

## Repository layout

```
src/            C sources (main, ldap, ldap_insights, config, export, error_handler, mock, term_escape)
include/        C headers (types, config, aclguard_ldap, error_handler, export, ldap_insights, mock, term_escape)
tests/          C regression tests, shell smoke tests
scripts/        demo_mock.sh, simulate_kerberoasting.py, record_demo.go
data/mock/      synthetic LDAP fixtures for --mock
wiki/           GitHub-wiki-style docs (legacy v1.0-era, partially stale)
docs/           current documentation (README, usage, CLI reference, operator, demo, GOAD lab, diagrams, threat model, security scanning, integrations, ADRs)
README_v1.0.md  archived v1.0 snapshot — historical, do not treat as current
```

## Conventions

- **Commits**: Conventional Commits, one logical change per commit (micro-commits). Never mix docs and code in one commit.
- **C code**: `gcc -Wall -Wextra -pedantic` clean; explicit memory management with free paths; no new globals.
- **Docs**: update README/ARCHITECTURE when behavior or CLI changes. Never use emojis in new docs.
- **No fabricated state**: mark planned/unimplemented features as planned. Current facts live in code, headers (`config.h` version macros), and `CHANGELOG.md`.

## Guardrails

- **Do not push.** Commits stay local unless the operator approves.
- **Do not delete the demo layer**: `scripts/demo_mock.sh`, `data/mock/`, `README_v1.0.md`, legacy wiki pages. Separate operator-owned cleanup pass.
- **Do not rename** the repo, binary, or `ACLGuard*` identifiers.
- **Preserve code structure**; the Go rewrite replaces internals, not layout.
- **Documentation-only tasks** stay documentation-only.

## Context for doc edits

- Version/codename truth: `include/config.h` (`ACLGUARD_VERSION "2.0.0"`, `ACLGUARD_CODENAME "Purple"`).
- CLI truth: `print_usage()` in `src/main.c`.
- Legacy export flags currently work only without filename arguments; a filename is parsed as an unknown subcommand.
- MITRE mapping: [usage guide table](docs/USAGE.md#interpret-the-risk-score) (T1078.002, T1098, T1484, T1484.001, T1552, T1558.003).
- Integration targets (NightForge harness, C4, V3IL, security-research): [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Live state outranks the record (fleet rule, 2026-10-26)

A measurement taken now outranks any document, skill or config that contradicts it — including this
file. Never pin live facts (model ids, prices, ports, paths, versions) in docs or skills: name the role
and resolve it live. Before a dispatch, run `cr1ms0n-fleet-check` (it fails loudly on a dead pin).
Canonical rule and its origin: `~/Documents/ai-lab-vault/AGENTS.md` § "Live state outranks the record".
