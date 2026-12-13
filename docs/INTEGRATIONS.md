# Integration Targets

How Lantern (ACLGuard) fits into the surrounding CR1MS0N Security / Azrael Security infrastructure. Facts about each target are verified against the respective repositories; Lantern-side integration points are **planned** unless marked otherwise.

## Overview

```mermaid
flowchart LR
    L[Lantern audit] --> JSON[JSON findings]
    JSON --> NF[NightForge harnessd\nloopback API]
    JSON --> C4[C4 C2 CLI]
    JSON --> AZ[Azrael Security\nresearch writeups]
    L -. runs on .-> V[V3IL lab nodes]
    V --> DC[Lab domain controllers]
```

## NightForge workstation and `harnessd`

**What it is.** NightForge is the operator workstation, with version-controlled desktop configuration and rootless Podman toolchains. One supporting in-repo component is the `harnessd` Go service (`nightforge` repo, `cmd/harnessd/`), a loopback API that exposes health, service, pipeline, notification, and usage evidence; harness scripts cover failure mining, proposals, gates, and snapshots. Lantern integration would consume that supporting harness interface; it is not bundled with NightForge today.

**Integration contract (planned).**

- Scheduled ACLGuard audits emit JSON findings; a collector posts the scan summary to the harness health layer (or a harness pipeline script consumes the findings file directly, mirroring `scripts/harness/*.sh` input conventions).
- **Drift detection**: the Lantern target requires deterministic, diffable output. The current C baseline does not provide that contract yet — scan timestamps and elapsed-time metrics vary — so a present-day drift job must normalize or ignore those fields before diffing.
- Alignment: harnessd is Go + JSON/JSONL; Lantern's target design is Go + stable JSON. The shipping C baseline already emits subcommand JSON, but not the target graph/audit contract. Contract remains a findings JSON file plus optional `POST /api/v1/...` ingestion.

**Data flow (planned):**

```text
cron: aclguard alerts --recent --json > data/audit/YYYY-MM-DD.json
      scripts/harness/failure-miner.sh  (or new drift-miner) → proposal/gate evidence
```

## C4 — C2 Control Center

**What it is.** A Go CLI (`c4`, `github.com/CR1MS0N-Operator/c4`) for operating C2 infrastructure: native Mythic lifecycle and GraphQL API operations, native AdaptixC2 Compose lifecycle operations, native Sliver daemon lifecycle operations, and operator-configured generic exec-provider wrappers for frameworks such as Havoc or custom tooling. Listener, callback, and payload operations remain Mythic-only; there is no dedicated Havoc provider. Use the Go toolchain required by that repository's `go.mod`.

**Integration contract (planned).**

- Lantern provides pre-engagement AD reconnaissance for C2 operations planning: operators on Tairn (attack node) run Lantern against the target domain before deploying C2, mapping privileged accounts and credential-bearing service principals.
- Output feeds operational decisions: which accounts are Kerberoastable (T1558.003 findings), which are Domain Admins, which paths lead to the domain from a foothold.
- No code coupling required — findings JSON is the handoff artifact.

## V3IL — offensive security infrastructure

**What it is.** CR1MS0N Security's production offensive-security homelab, in the [`V3IL`](https://github.com/CR1MS0N-Operator/V3IL) repository: a WireGuard hub-and-spoke mesh connecting Cerberus (edge sensor and services hub), NightForge (operator workstation and VM host), Tairn (attack node), Hermes (disposable redirector), and operator-controlled mobile access. Mesh addressing and ingress rules are operator-controlled and intentionally not repeated here; no node is directly reachable from WAN.

**Integration contract (planned).**

- **Deployment**: Lantern builds and runs from NightForge (operator) or Tairn (attack node) against lab domain controllers inside the lab network.
- **Scope**: scans target lab AD only, through the WireGuard mesh; results stay on the engaging node per the [SECURITY.md](../SECURITY.md) data boundary.
- **Read-only posture**: a dedicated read-only bind account on the lab domain, never Domain Admin credentials.

## Azrael Security

**What it is.** The active [`azrael-security`](https://github.com/CR1MS0N-Operator/azrael-security) repository and public site present offensive-security research, red team infrastructure, and vulnerability analysis. The older `security-research` repository is archived and is not a current publishing target.

**Integration contract (planned).**

- Lantern findings feed research writeups: MITRE-mapped permission findings (T1078.002, T1098, T1484, T1484.001, T1552, T1558.003) are reproducible evidence for detection engineering and AD abuse-path research.
- The graph export (nodes + edges) supports path-analysis research: shortest abuse paths, nested group inheritance, privilege escalation chains.
- Anonymization applies: any finding published through Azrael Security must have DNs, usernames, and domain names replaced with placeholders (see [SECURITY.md](../SECURITY.md)).

## Contract summary

| Target | Repo | Interface | Status |
|--------|------|-----------|--------|
| NightForge `harnessd` | `nightforge` | Findings JSON → harness layers/JSONL | Planned |
| C4 | `c4` | Findings JSON as recon handoff | Planned |
| V3IL | `V3IL` | Runs on NightForge/Tairn vs lab AD | Planned |
| Azrael Security | `azrael-security` | MITRE-mapped findings, anonymized | Planned |
