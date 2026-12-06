# Integration Targets

How Lantern (ACLGuard) fits into the surrounding CR1MS0N Security / Azrael Security infrastructure. Facts about each target are verified against the respective repositories; Lantern-side integration points are **planned** unless marked otherwise.

## Overview

```mermaid
flowchart LR
    L[Lantern audit] --> JSON[JSON findings]
    JSON --> NF[NightForge TETHER harness\nharnessd :9191]
    JSON --> C4[C4 C2 CLI]
    JSON --> SR[security-research\nwriteups]
    L -. runs on .-> V[V3IL lab nodes]
    V --> DC[Lab domain controllers]
```

## NightForge harness (`harnessd`)

**What it is.** NightForge is the Omarchy-based Arch Linux operator workstation, with version-controlled desktop configuration, rootless Podman toolchains, and the TETHER harness control plane. Its `harnessd` Go service (`nightforge` repo, `cmd/harnessd/`) listens on `127.0.0.1:9191` by default and exposes health, service, pipeline, notification, routing, and usage evidence; harness scripts cover failure mining, proposals, gates, and snapshots.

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

**What it is.** A Go CLI (`c4`, `github.com/CR1MS0N-Operator/c4`) for managing C2 infrastructure through Docker Compose and the Mythic GraphQL API. Current scope is Mythic plus generic exec providers; there is no dedicated Sliver provider, and Mythic destruction is not implemented. Use the Go toolchain required by that repository's `go.mod`.

**Integration contract (planned).**

- Lantern provides pre-engagement AD reconnaissance for C2 operations planning: operators on Tairn (attack node) run Lantern against the target domain before deploying C2, mapping privileged accounts and credential-bearing service principals.
- Output feeds operational decisions: which accounts are Kerberoastable (T1558.003 findings), which are Domain Admins, which paths lead to the domain from a foothold.
- No code coupling required — findings JSON is the handoff artifact.

## V3IL — offensive security infrastructure

**What it is.** CR1MS0N Security's production offensive-security homelab, in the [`V3IL`](https://github.com/CR1MS0N-Operator/V3IL) repository: a WireGuard hub-and-spoke mesh connecting Cerberus (edge sensor and services hub, `10.10.10.1`), NightForge (operator workstation and VM host, `10.10.10.3`), Tairn (NixOS attack node with Mythic C2, `10.10.10.4`), Hermes (disposable redirector, `10.10.10.5`), and the operator's iPhone. No node is directly reachable from WAN.

**Integration contract (planned).**

- **Deployment**: Lantern builds and runs from NightForge (operator) or Tairn (attack node) against lab domain controllers inside the lab network.
- **Scope**: scans target lab AD only, through the WireGuard mesh; results stay on the engaging node per the [SECURITY.md](../SECURITY.md) data boundary.
- **Read-only posture**: a dedicated read-only bind account on the lab domain, never Domain Admin credentials.

## security-research (Azrael Security)

**What it is.** The Azrael Security research repo (`security-research`) documents original offensive security research with a five-phase methodology (baseline establishment, boundary identification, deviation testing, impact mapping, documentation) and MITRE ATT&CK mapping.

**Integration contract (planned).**

- Lantern findings feed research writeups: MITRE-mapped permission findings (T1078.002, T1098, T1484, T1484.001, T1552, T1558.003) are reproducible evidence for detection engineering and AD abuse-path research.
- The graph export (nodes + edges) supports path-analysis research: shortest abuse paths, nested group inheritance, privilege escalation chains.
- Anonymization applies: any finding published to security-research must have DNs, usernames, and domain names replaced with placeholders (see [SECURITY.md](../SECURITY.md)).

## Contract summary

| Target | Repo | Interface | Status |
|--------|------|-----------|--------|
| NightForge harness | `nightforge` | Findings JSON → harness layers/JSONL | Planned |
| C4 | `c4` | Findings JSON as recon handoff | Planned |
| V3IL | `V3IL` | Runs on NightForge/Tairn vs lab AD | Planned |
| security-research | `security-research` | MITRE-mapped findings, anonymized | Planned |
