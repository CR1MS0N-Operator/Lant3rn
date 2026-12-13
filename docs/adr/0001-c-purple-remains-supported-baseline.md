# 0001: Keep C Purple as the supported baseline until Go parity

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

The working repository contains a C implementation identified by `include/config.h` as version `2.0.0`, codename `Purple`. The Lantern Go rewrite is documented in `ARCHITECTURE.md`, but the repository has no `go.mod`, no `cmd/lantern/`, and no Go implementation of the current CLI.

Presenting Lantern as already available would send operators toward commands and properties that do not exist. At the same time, ignoring the C baseline because a rewrite is planned would leave the only working implementation undocumented and unmaintained.

## Decision

Treat **C v2.0.0 “Purple”** as the supported baseline until the Go CLI reaches drop-in parity for the documented command surface and passes the same smoke/regression expectations. Documentation must label current C behavior and planned Lantern behavior separately.

The C binary remains the supported operational path at least through migration step 4 in [ARCHITECTURE.md](../../ARCHITECTURE.md#3-migration-path), when CLI subcommands match the current contract.

## Consequences

- C defects that affect correctness, operator safety, or the existing contract remain in scope for fixes.
- New architecture investment should favor the Go migration rather than expanding the legacy C surface.
- README, usage, operator, and integration docs must not use target `lantern` commands as working examples.
- The planned Go design can still be documented, but only in sections marked as target or planned.

## Implementation anchors

- Version identity: `ACLGUARD_VERSION` and `ACLGUARD_CODENAME` in `include/config.h`
- Working CLI dispatcher: `src/main.c`
- Migration gate: `ARCHITECTURE.md`, section “Migration path”
- Language policy and repository guidance: `AGENTS.md`

## Alternatives considered

- **Rewrite immediately without maintaining C:** rejected because it would leave no supported working CLI during the migration.
- **Keep expanding C indefinitely:** rejected because the operator language policy places first-party tools in Go and the documented target architecture depends on a composable pipeline.
- **Rename the current binary or repository now:** rejected; repository guidance reserves rename actions to the operator.
