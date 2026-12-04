# Architecture decision records

A decision lands here when it changes what Shapoclyack ships or promises across
components and releases — what a customer receives, verifies or depends on —
rather than how one feature works. Feature design stays in its own guide.

| # | Decision | Status | Issue |
|---|---|---|---|
| [0001](0001-pulse-distribution-model.md) | Distribution model for the default Pulse backend | **Accepted** — private GenDec, binary and source on request; publish archives checksums, notes and SPDX SBOM (2026-12-03) | [#340](https://github.com/onixus/Shapoclyack/issues/340) |
| [0002](0002-replacing-nmap-functions.md) | Where the functions Nmap provided move to | **Accepted** — onixus, 2026-10-10 | [#549](https://github.com/onixus/Shapoclyack/issues/549) |
| [0003](0003-port-discovery-backend.md) | Retain Naabu pending discovery-backend acceptance | **Accepted** — retain Naabu; backend promotion remains gated (2026-10-20) | [#452](https://github.com/onixus/Shapoclyack/issues/452) |
| [0004](0004-local-operator.md) | Local operator with explicit provider and tool boundaries | **Accepted** — onixus, 2026-10-21; implementation requested, hardware acceptance pending | [#584](https://github.com/onixus/Shapoclyack/issues/584) |
| [0005](0005-local-operator-mac-acceptance.md) | Mac primary operator acceptance; NVIDIA separate | **Accepted** — onixus, 2026-10-25 | [#583](https://github.com/onixus/Shapoclyack/issues/583), [#609](https://github.com/onixus/Shapoclyack/issues/609) |
| [0006](0006-native-perimeter-observations.md) | Native informational perimeter observations | **Accepted** — user, 2026-10-29 | — |
| [0007](0007-product-licensing.md) | Product licensing with signed entitlements | **Accepted** — user, 2026-11-14 | — |
| [0008](0008-isolated-screenshot-worker.md) | Screenshot capture only in an isolated browser worker | **Accepted** — user, 2026-11-12 | — |
| [0009](0009-scan-throughput-okr.md) | Throughput model for the 10 000 hosts/hour OKR | **Accepted** — onixus, 2026-11-27 | [FTT-059](../ftt-pulse-2026-059-throughput-adr-acceptance.md) |
| [0010](0010-throughput-s1-s3-sharding.md) | S1 parallel enrichment, S3 chunk overlap, job sharding | **Accepted** — onixus, 2026-11-27 | FTT-052 |
| [0011](0011-executor-queue-depth-autoscale.md) | Executor KEDA/HPA on shard and job queue depth (S2) | **Accepted** — onixus, 2026-11-27 | FTT-053 |
| [0012](0012-stage2-enrichment-queue.md) | Stage2 enrichment queue after Stage1 inventory (S4) | **Accepted** — onixus, 2026-11-27 | FTT-054 |
| [0013](0013-product-defaults-speed-intents.md) | Product defaults — speed intents without cipher-enum/plugins | **Accepted** — onixus, 2026-11-27 | FTT-056 |
| [0014](0014-throughput-heuristics-s5.md) | Throughput heuristics S5 (historical∪top-N, JARM/tls-enum gates) | **Accepted** — onixus, 2026-11-27 | FTT-057 |
| [0015](0015-stage2-queue-depth-keda.md) | Stage2 enrichment queue-depth KEDA trigger (Path B) | **Accepted** — onixus, 2026-11-27 | FTT-058 |
| [0016](0016-reject-s6-ebpf-masscan-okr.md) | Reject S6 (eBPF/XDP / masscan-class TX) as OKR primary | **Rejected** — onixus, 2026-11-27 | [FTT-059](../ftt-pulse-2026-059-throughput-adr-acceptance.md) |

Throughput ADRs **0009–0016** are accepted or rejected together by the
[FTT-PULSE-2026-059](../ftt-pulse-2026-059-throughput-adr-acceptance.md)
acceptance pack. IB checklist:
[security-acceptance-throughput-okr.md](../security-acceptance-throughput-okr.md).

Decisions taken before this directory existed are recorded where they were
made: the endpoint-inventory decisions in
[Agent_plan.md §17](../../Agent_plan.md#17-architecture-decision-records-adrs).

## Conventions

- One file per decision, `NNNN-short-title.md`, numbered in order of creation.
  Numbers are never reused.
- **Status** is one of *Proposed*, *Accepted*, *Rejected* or *Superseded by
  NNNN*. A *Proposed* record is a question to the owner: its recommendation is
  not policy, and nothing in the product may depend on it, until the record is
  *Accepted*. The person who accepts it is named with the date.
- An accepted record is not rewritten when the decision changes. A new record
  supersedes it and both link to each other, so the reasoning that was true at
  the time stays readable.
- Sections: *Context* (facts, with file references), *Decision drivers*,
  *Options*, *Recommendation* or *Decision*, *Consequences*, and *Not decided
  here* — the neighbouring decisions the record deliberately leaves to other
  issues.
- Facts are cited to code or to a measurement with its environment. A record
  that needs a number nobody has measured says so instead of estimating it.
