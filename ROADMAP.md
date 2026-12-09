# Shapoclyack Roadmap

Delivery status and product boundaries. Not an install guide — start at
[docs/README.md](docs/README.md). Release behavior is [CHANGELOG.md](CHANGELOG.md).

Phase tables, Wave 0–2, and the 2026-10 enterprise reconciliation live in
[docs/archive/roadmap-phases.md](docs/archive/roadmap-phases.md). A **Done**
row there is a historical claim, not evidence that the current `main` or a
deployment was accepted.

**Repository:** [`onixus/shapoclyack`](https://github.com/onixus/Shapoclyack)  
**Domain target:** MSSP and enterprise vulnerability management (up to **50,000 assets**)

## Delivery snapshot

Checked **2026-12-09**. Release being prepared: [shapoclyack-0.52-1209](docs/releases/0.52-1209.md)
(cut from `0132a9ce`). Its images are not published. The published install
baseline remains [shapoclyack-0.51-1129](https://github.com/onixus/Shapoclyack/releases/tag/shapoclyack-0.51-1129)
until those indexes are recorded. Later source changes belong in `## Unreleased`.

This pass confirmed GitHub issue state. It did not re-audit code, rerun CI,
or accept a deployment. The last code-level enterprise reconciliation named
in [EPIC #370](https://github.com/onixus/Shapoclyack/issues/370) is
2026-11-18. Where this file and that body disagree, the issue state wins
and the disagreement is named below.

| Read this for | Section |
|---|---|
| What the tracks mean | [How to read this file](#how-to-read-this-file) |
| Work that is still open | [Open now](#open-now) |
| Enterprise acceptance gaps | [EPIC #370](#enterprise-readiness-review-epic-370) |
| What is worth building, and what is refused | [Track E](#track-e--product-direction), [Not doing](#not-doing-and-why) |
| Closed platform, GA, and VM history | [Closed tracks](#closed-tracks) and the [archive](docs/archive/roadmap-phases.md) |

## How to read this file

Six workstreams. Capability being done does not mean the install is
production-ready or that the product replaces Tenable, Qualys, or Rapid7.

| Track | Question | Where the detail lives | State |
|-------|----------|------------------------|-------|
| **A — Platform** | What can it do? | [Archive](docs/archive/roadmap-phases.md#execution-phases): Phases 1–11, P0–P4 | Closed as merged. Not a deployment acceptance |
| **B — Production readiness** | May it be run for real? | [EPIC #154](https://github.com/onixus/Shapoclyack/issues/154), archive Track B | Closed in `0.43-0828` / `0.44-0907`. Superseded by Track E / #370 |
| **C — VM product** | Scanner, or vulnerability management? | [EPIC #134](https://github.com/onixus/Shapoclyack/issues/134) | Closed |
| **D — Endpoint inventory** | What is installed on managed hosts? | [Agent_plan.md](Agent_plan.md) | Closed (S1–S10). Fleet acceptance of signed packages and client certificates is still an operator step |
| **E — Product direction** | What is worth building next? | [Below](#track-e--product-direction) | Open: #370 and the local operator |
| **F — FSTEC** | Can a frozen profile be prepared for conformity assessment? | [docs/fstec-certification.ru.md](docs/fstec-certification.ru.md) | Planned |

**Terminology.** A **sensor** is a remote scanning node (`agent/worker.py`,
`agent_kind = scanner`). The **Agent** is the Lariska endpoint agent
(`agent_kind = endpoint`); it submits inventory and never claims jobs. The
bare word "agent" means Lariska. Identifiers are unchanged: the `agents`
table, `/api/agents`, `OCTO_AGENT_*`, the `agent/` package, and the console
route `/agents` (titled "Sensor Fleet").

A status duplicated in two places will disagree with itself. This file links.
The issue, the owner guide, or `CHANGELOG.md` decides.

## Open now

| Area | Issue | What is still open |
|------|-------|--------------------|
| Enterprise readiness | [#370](https://github.com/onixus/Shapoclyack/issues/370) | 12 of the original #308–#368 remain open. Same set as the 2026-11-18 epic body. See [the table](#enterprise-readiness-review-epic-370) |
| Run comparison | [#580](https://github.com/onixus/Shapoclyack/issues/580) | Evidence-aware diff of two runs, including coverage completeness. The existing run comparison does not close this |
| Local operator | [#583](https://github.com/onixus/Shapoclyack/issues/583), [#585](https://github.com/onixus/Shapoclyack/issues/585), [#609](https://github.com/onixus/Shapoclyack/issues/609) | Mac acceptance gates and a separate physical NVIDIA 8 GiB acceptance. Contract tests are not model-quality or deployment evidence |
| FSTEC | Track F | Certification boundary and evidence pack. Not started as a release train |

[#578](https://github.com/onixus/Shapoclyack/issues/578) and
[#579](https://github.com/onixus/Shapoclyack/issues/579) are **closed
completed** (2026-10-24 and 2026-10-27). Older copies of this file still
listed them as planned. This pass did not re-verify the implementation.

## Enterprise-readiness review (EPIC #370)

**Source of truth:** [EPIC #370](https://github.com/onixus/Shapoclyack/issues/370)
(`gh issue list --label enterprise`). Open set confirmed **2026-12-04**.
Remainder text is the epic's 2026-11-18 reconciliation
(`origin/main @ 111048b6` at that time), not a new code audit. An open issue
can contain delivered milestones. A merge does not publish a release or
accept an install.

Of the original 61 issues #308–#368, **49 are closed and 12 are open**.
That is a task count, not a percentage of enterprise readiness.

| Area | Still open | Remainder recorded on 2026-11-18 |
|------|------------|----------------------------------|
| Supply chain | [#313](https://github.com/onixus/Shapoclyack/issues/313) | Production signing, admission evidence, and release-key operation. RLS (`0067`) and legacy artifact migration (#311) already exist |
| IAM | [#322](https://github.com/onixus/Shapoclyack/issues/322), [#324](https://github.com/onixus/Shapoclyack/issues/324), [#326](https://github.com/onixus/Shapoclyack/issues/326) | Password history, reset, and first-login change; invitations and access recertification; organization hierarchy. SAML/LDAP login is #317 and is implemented |
| DR, sizing, platforms | [#333](https://github.com/onixus/Shapoclyack/issues/333), [#337](https://github.com/onixus/Shapoclyack/issues/337), [#340](https://github.com/onixus/Shapoclyack/issues/340), [#342](https://github.com/onixus/Shapoclyack/issues/342) | Cluster and real-storage DR; production-durability sizing; the Pulse distribution decision is accepted (private GenDec, binary and source on request; publish archives checksums, notes and SBOM); OpenShift SCC. The Helm chart is implemented; OCI publication and real ESO acceptance are not |
| Integrations | [#350](https://github.com/onixus/Shapoclyack/issues/350), [#353](https://github.com/onixus/Shapoclyack/issues/353), [#355](https://github.com/onixus/Shapoclyack/issues/355) | LDAP/AD computer sync and customer ServiceNow acceptance; Azure DevOps ticket transport; SFTP report delivery, signing-key rotation, and console group distribution |
| Fleet matching | [#358](https://github.com/onixus/Shapoclyack/issues/358) | Acceptance of the RHEL, SLES, and Amazon Linux advisory feeds against a real fleet. Providers are merged ([#494](https://github.com/onixus/Shapoclyack/pull/494)) |

Delivered #370 contracts and their named leftovers (MFA-by-permission,
scan-queue priority, SCIM, signed Lariska packages, sensor client
certificates, CRL) are in the archive's
[2026-10-21 table](docs/archive/roadmap-phases.md#enterprise-readiness-review-epic-370).
Do not treat that table's "14 open" count as current.

## Track E — Product direction

The platform is technically ahead of most open-source scanners. As a product
it is still an external scanner with a strong risk engine: explainable NIST
scoring, findings as entities with lifecycle and SLA, and asset identity with
an evidence trail. It is not yet a replacement for a commercial VM suite or
a turnkey MSSP pipeline.

Gaps that still block replacement, not just adoption:

| Gap | State |
|-----|-------|
| Authenticated assessment of the whole estate | Partial. Debian, Ubuntu, Windows/MSRC, and bound RPM providers match into the finding lifecycle. Language ecosystems, macOS, non-distribution Windows software, and unbound RPM channels do not. Fleet acceptance is [#358](https://github.com/onixus/Shapoclyack/issues/358) |
| Enterprise IAM | Partial. OIDC, SAML, LDAP bind, SCIM, WebAuthn, tenant roles, and service-token controls are in. Password lifecycle, invitations, and recertification are the open #370 rows |
| Report factory and compliance mapping | Largely in. SFTP, key rotation, console group distribution ([#355](https://github.com/onixus/Shapoclyack/issues/355)), and per-control ownership remain |
| Asset context without hand entry | Partial. CSV/JSON import and a bounded ServiceNow connector are in. Customer acceptance and LDAP/AD asset sync are [#350](https://github.com/onixus/Shapoclyack/issues/350) |
| Closed remediation loop | Partial ([#183](https://github.com/onixus/Shapoclyack/issues/183)). A targeted re-scan can verify a network finding. Classes a re-scan cannot observe still close on an assertion |

**Local operator ([#583](https://github.com/onixus/Shapoclyack/issues/583)).**
In progress. Strict v1 contracts, [ADR 0004](docs/adr/0004-local-operator.md),
a bounded worker, and an optional `/operator` console are implemented. The
owner's acceptance profile is a Mac ARM64 CPU container
([ADR 0005](docs/adr/0005-local-operator-mac-acceptance.md)); physical NVIDIA
8 GiB is [#609](https://github.com/onixus/Shapoclyack/issues/609) and is not
that gate. Measured domain quality, offline cold start, and deployment
acceptance ([#585](https://github.com/onixus/Shapoclyack/issues/585)–#593)
remain open. The quality gate reports `exposed_only` while every case was
seen only in development. Kubernetes deployment of the operator is
unsupported. Adapter tests do not establish model quality or live provider
access.

**Later, after the loop is closed.** Cloud inventory connectors (AWS, GCP,
Azure) and Active Directory computer sync; ProjectDiscovery `httpx` / `tlsx`;
false-positive feedback. More discovery before findings are driven to a fix
adds noise. CSV import covers the connector gap until then.

### Not doing, and why

- **No DAST of our own.** Keep the interface. Active out-of-band testing
  against a customer perimeter is a different product and a different legal
  exposure. See [the integration concept](docs/projectdiscovery-integration-concept.md).
- **Lariska does not become an EDR.** Inventory plus patch level is the niche.
  Behavioural telemetry is a different market and a different support duty.
- **No general-purpose credentialed scanning over SSH, WinRM, or SNMP**
  ([#368](https://github.com/onixus/Shapoclyack/issues/368), decided
  2026-10-15). Managed hosts use Lariska for versioned software inventory
  and patch-gap assessment. A second remote-login collector would duplicate
  that path and put privileged target secrets on every sensor. This does not
  claim host configuration or compliance auditing. Appliances that cannot run
  Lariska keep network observations only. Limited SNMPv3 read-only inventory
  is a possible future feature, not committed scope. Sensor SSH deployment
  and the standalone SNMPv2c informational probe stay separate. See
  [operator coverage boundaries](docs/operations.md#credentialed-scanning-scope-and-coverage-368).
- **No attack-path engine yet.** There is no data on internal topology,
  privilege, or segmentation. Revisit after context connectors exist.
- **No new scoping sources** until the remediation loop is the bottleneck
  that remains. It is not "we find too little".
- **No third UI rewrite.** New data gets a screen. Track C stays closed.
- **No ticketing system inside the platform.** Deepen synchronization. Do not
  replace Jira.
- **No CSPM.** Cloud inventory is in scope. Cloud configuration audit is not.

### What to measure

`GET /api/adoption` and the Adoption page compute, per tenant and window,
closures, SLA adherence, time to fix, reopen share, owner and scan coverage,
and overlay age — from tables that already exist, `null` where there is
nothing to divide by. The opt-in aggregated export is not built. Technical
SLOs stay in [docs/slo.md](docs/slo.md).

One control question per quarter: **did closed-and-verified findings per
analyst go up?** If not, the new function produced data rather than outcomes.

## Closed tracks

**Track A.** Phases 1–11 and P0–P4 are merged: NATS, tenancy, ClickHouse,
the Next.js console, asset inventory, outside-in discovery, exposure
fingerprinting, asset-level alerting, and the durable control plane. Detail:
[archive](docs/archive/roadmap-phases.md#execution-phases).

**Track B.** [EPIC #154](https://github.com/onixus/Shapoclyack/issues/154)
is closed. Fail-closed startup, users in Postgres, backup drill, and Wave 2
shipped by `0.43-0828`. The next readiness pass is #370, not a reopening of
#154.

**Track C.** [EPIC #134](https://github.com/onixus/Shapoclyack/issues/134)
is closed: NIST scoring, the finding lifecycle, asset context, and the
console built on them.

**Track D.** S1–S10 are merged. Signed native packages and the
client-certificate enrollment contract are implemented. Do not enable
`OCTO_AGENT_MTLS_MODE=required` before fleet acceptance. See
[Operations](docs/operations.md#sensor-client-certificates).

### P4 breakdown — differentiating features

Merged. The archive table is the implementation record:
[P4](docs/archive/roadmap-phases.md#p4-breakdown--differentiating-features).

P4.1 compares a certificate the scanner already parsed with the name used to
reach it. PTR names are not evidence: a reverse name belongs to the
address-block owner. P4.2 merges an IP observation and a bare FQDN only when
forward DNS and a certificate on that IP both cover the name. Shared hosting
is recorded and not merged. P4.3 groups the attack-surface graph by
operator-set owner. P4.4 captures web screenshots only in the isolated worker
([ADR 0008](docs/adr/0008-isolated-screenshot-worker.md)); scanner images
ship no browser.

## Status legend

| Status | Meaning |
|--------|---------|
| **Done** | Merged. May be ahead of the latest tag — read `## Unreleased`. Not deployment or fleet acceptance |
| **Planned** | Named here or in an issue; not started |
| **In progress** | Active issue with delivered milestones and a named remainder |
| **Partial** | A control exists and a named path around it, or a named population, remains |

Update this file when an open row closes or a new exclusion is decided.
Do not copy phase tables back into it. Add a source revision, and do not
treat an issue close as CI or customer acceptance.
