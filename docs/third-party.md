# Third-party components

This page is an operational inventory, not legal advice. Verify the exact image
contents and license texts for the release you distribute.

## This project's own licence

Shapoclyack is licensed under the **Apache License 2.0** ([LICENSE](../LICENSE)).
Attributions that must travel with the source and with every image built from it
live in [NOTICE](../NOTICE) — keep that file with any redistribution, and add to
it rather than replacing it if you build derivative images.

Apache-2.0 covers the code in this repository. It says nothing about the
third-party components below, which keep their own terms: an image is an
aggregate, and the most restrictive component in it governs what you may do with
that image. This is why Nmap, whose licence restricts redistribution, is not in
the images — see the next section.

## Scanner tools

**Nmap is not part of the distribution, and the product does not run it.** The
published `ghcr.io/onixus/shapoclyack-scanner` and `...-aio` images contain no
Nmap binary, no NSE data, and no `nmap-vulners`/`Vulscan` scripts, and since
#548 no code path calls Nmap: Pulse is the only `service_probe.backend` and
covers service/OS/CVE detection. This removes the Nmap Public Source License
question for every artifact Shapoclyack publishes and for every sensor host.
`shapoclyack-0.47-1009-rc1` is the last release that also published `-nmap`
image tags (built with `INSTALL_NMAP=1`). What replaced which setting, and what
is still missing, is in [Migrating off Nmap](nmap-migration.md). The recorded
Nmap output of the comparison corpus (`tests/fixtures/nmap_pulse_corpus/`) was
produced on a test stand and ships in no image.

| Component | Documented pin/source | License family | Notes |
|---|---|---|---|
| Nmap | Debian package | Nmap Public Source License v0.95 | **Not bundled and not used** ([Migrating off Nmap](nmap-migration.md)). If you install it for your own purposes, review the commercial/OEM redistribution restrictions before redistributing an image that contains it |
| Naabu | `v2.6.1` (`NAABU_VERSION`) | MIT | ProjectDiscovery |
| DNSx | `v1.2.3` (`DNSX_VERSION`) | MIT | ProjectDiscovery |
| Pulse | GenDec release tag (`PULSE_VERSION`, currently `v1.3.0`) + per-platform sha256 pinned in `scripts/pulse-pinned.sha256` | MIT | Default service-probe backend (banner/OS/CVE detection); replaces Nmap in the default image. **`onixus/GenDec` is a private repository** — see the note below |
| Nuclei | `NUCLEI_VERSION` build argument (currently `v3.11.1`) | MIT | Pin tool and templates |
| DejaVu Sans | Debian package `fonts-dejavu-core` (API, scanner, and all-in-one images — `Dockerfile.api`, `Dockerfile`, `Dockerfile.allinone`); a 27 KB Latin+Cyrillic subset in `tests/fixtures/fonts/` | Bitstream Vera licence + public domain (DejaVu changes) | Unicode face for PDF reports (`api/services/reports/render.py` and the scan `summary.pdf` in `scanner/pipeline/pdf_report.py`); without it both fall back to fpdf2's Latin-1 core fonts. The subset is a test fixture only, not shipped in any image |
| Playwright / Chromium | pinned in `requirements-screenshot-worker.txt`; Chromium installed only by `Dockerfile.screenshot-worker` | Apache-2.0 (Playwright); Chromium under its own licences | **Screenshot-worker image only.** Scanner, API, and all-in-one images do not install it. Capture is unsupported without that Deployment |
| nuclei-templates | Git reference (`NUCLEI_TEMPLATES_REF`, currently `v9.9.4`) | MIT | Template content has its own provenance |
| nmap-vulners | Git reference | GPL-3.0 | **Not bundled and not used** (the NSE stage is gone). CVE by version is `retro_match` and `pulse --cve` |
| Vulscan | — | GPL-3.0 | **Not bundled and not used** (the NSE stage is gone; `scripts/fetch-vulscan-db.sh` was removed with it) |

**Pulse comes from a private repository.** `onixus/GenDec` is not public, so
a `docker build` of `Dockerfile` or `Dockerfile.allinone` needs a GitHub token
with `contents:read` on it (`--secret id=github_token,…`), and a reviewer
outside this organisation cannot read the source of the component that does
service, OS and CVE detection on the default path. Two things reduce, but do
not remove, what that costs:

- The tarball is verified against a sha256 committed in this repository
  (`scripts/pulse-pinned.sha256`), not against a checksum file fetched from the
  same release. Bumping `PULSE_VERSION` without bumping the pin fails
  `tests/test_pulse_supply_chain.py`, and `PULSE_SKIP_CHECKSUM=1` cannot turn
  the check off for a pinned version.
- The GenDec release itself ships `checksums.txt` and its keyless cosign
  bundle, not an SPDX file. `scripts/fetch-pulse-release-evidence.sh` records
  those two, the release notes, and an SPDX 2.3 SBOM built from
  `packaging/generate_sbom.sh` at the same tag (`cargo metadata --locked`;
  the publish agent runs that in a pinned Rust image when it has no cargo).
  `Jenkinsfile.publish` archives that set as `dist/pulse-evidence/` on every
  publish, including a dry run. It is the copy a customer receives; it is not
  a public GenDec release.
- GenDec signs each release's `checksums.txt` with cosign in keyless mode.
  `scripts/pulse-pin.sh` verifies that signature against GenDec's release
  workflow on that tag before printing a digest to pin, so provenance is
  checked at the moment a new version enters this repository. The old `v1.1.0`
  pins predate signing and were taken with `PULSE_PIN_ALLOW_UNSIGNED=1`.

What that still does not give: the signature proves the release came out of
GenDec's release workflow, not that the code that went into it was reviewed by
anyone outside the organisation. For a reviewer who cannot read the repository,
that remains the gap.
`--build-arg INSTALL_PULSE=0` builds an image without Pulse and without a
token; that image has no service-probe backend of its own: the scanner fails the run
with an explicit error rather than scanning without services, so run it
ports-only (`--skip-nse`) or give it a Pulse binary of your own.

The owner of GenDec decided the distribution model (#340, 2026-12-03): the
repository stays private. The Pulse binary and the source are given to a
customer on request, not published. What travels with a Shapoclyack publish
without that request is the evidence set above — checksums, signature bundle,
release notes, the SPDX SBOM and `pulse-notice.txt` — archived by
`Jenkinsfile.publish`. The notice is the MIT declaration from Cargo.toml plus
the tarball's `third-party-licenses/` tree; [NOTICE](../NOTICE) points at it.
A customer's check of the bytes inside the image still needs the tarball, which
is the on-request part. What a customer can already check from the public
image, and how, is in the
[release contract](release-contract.md#what-a-customer-can-verify-and-how).

## Base runtime

The Python images derive from `python:3.12-slim` and include Debian packages.
Relevant license families include:

| Component | License |
|---|---|
| CPython | PSF License Agreement |
| ca-certificates | MPL-2.0 data bundle |
| curl | curl license |
| git | GPL-2.0 |
| jq | MIT |
| unzip | Info-ZIP |

## Bundled data

These datasets are committed to the repository under `scanner/data/` and baked
into the images as the seed set, so the product is redistributing them and not
merely downloading them at build time. Refresh them with the matching script in
`scripts/`; each script merges rather than truncates, so a failed fetch keeps
the previous copy instead of publishing an empty one.

| Dataset | Path | Source | Terms | What is extracted |
|---------|------|--------|-------|-------------------|
| CVSS v4 | `cvss4/cvss4.json` | NVD | US government work, public domain | Base vectors and scores per CVE |
| EPSS | `epss/epss-overlay.json` | [FIRST.org](https://www.first.org/epss/) | **CC BY 4.0 — attribution required** | Exploit-prediction score and percentile per CVE |
| KEV | `kev/kev-overlay.json` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | US government work, public domain | The list of CVE ids in the catalog |
| Exploit maturity | `exploit/exploit-overlay.json` | Exploit-DB `files_exploits.csv`; Metasploit `modules_metadata_base.json` | GPL-2.0 (Exploit-DB), BSD-3-Clause (Metasploit Framework) | CVE ids only — which CVEs have public exploit code or a packaged module. No exploit code, titles or descriptions are copied |

One more dataset ships with the code rather than under `scanner/data/`, because
it must not be shadowed by an enrichment volume mounted there:

| Dataset | Path | Source | Terms | What is extracted |
|---------|------|--------|-------|-------------------|
| IANA service names | `scanner/pipeline/pulse_data/services.tsv` | [IANA Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv) | IANA registry data, dedicated to the public domain; **not** derived from Nmap's `nmap-services` (NPSL) | The first registered name per TCP/UDP port, lower-cased; ranges, aliases IANA marks as duplicates and unnamed rows are dropped. Passed to Pulse as `--services-db`. Regenerate with `scripts/build-pulse-services.py` |
| Pulse service probes | `scanner/pipeline/pulse_data/probes.json` (licence and provenance: `probes.json.LICENSE`) | [GenDec](https://github.com/onixus/GenDec) `src/scanner/probes.json` at tag `v1.3.0` (the database embedded in the pinned Pulse) | **MIT** (GenDec `Cargo.toml`; attribution kept in `probes.json.LICENSE`); the base is GenDec's set as its author states it (`probe_db.rs`: written by hand, `nmap-service-probes` not used; MIT from `Cargo.toml`, GenDec has no LICENSE file) — we have not verified that independently; the additions made here are written from scratch and are **not** derived from Nmap's `nmap-service-probes` (NPSL) | Upstream entries verbatim as the base; project-owned rules appended after them. Passed to Pulse as `--probe-db`. How to extend: [pulse-backend.md](pulse-backend.md#probe-database) |
| Public Suffix List | `scanner/pipeline/public_suffix_list.dat` | [publicsuffix.org](https://publicsuffix.org/list/) | MPL-2.0; committed unmodified with its licence header, so the file is its own source form | The whole list, as published — used to derive registrable (seed) domains and to refuse AXFR against a public suffix. Refresh with `scripts/fetch-public-suffix-list.sh` |
| Subdomain-takeover catalogue | `scanner/pipeline/takeover_fingerprints.json` | [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz); [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers) `http/takeovers`; Microsoft's dangling-DNS guidance | **CC BY 4.0 — attribution required** (can-i-take-over-xyz); MIT (nuclei-templates) | Per service: takeover status and the short error strings a provider shows for an unclaimed resource. A selection, re-expressed as a JSON catalogue with this project's own CNAME patterns, notes and ids; no prose is copied. Edited by hand — see [configuration.md](configuration.md#subdomain-takeover-detection) |
| Nuclei-derived Rhai checks | `shapo_rsync_modules`, `shapo_zookeeper_envi` | [nuclei-templates v9.9.4](https://github.com/projectdiscovery/nuclei-templates/tree/f4251b06c100067f230c4f54a1679de59802c7a4), authors pussycat0x and pdteam | Upstream MIT, reproduced in `scanner/pipeline/pulse_data/nuclei-templates.LICENSE`; reimplementations Apache-2.0 | Bounded probes for listable rsync modules and ZooKeeper `envi`; neither asserts access to service data |

Rhai plugins for Pulse ([Pulse plugins](pulse-plugins.md)) are authored in
`scanner/pipeline/pulse_data/plugins/` and installed from git
(`scripts/fetch-pulse-plugins.sh`); release images do not copy them, for the
same reason an enrichment volume must not be the only copy of the tree.
Three are adapted from
scripts of GenDec release v1.3.0 (MIT, per its `Cargo.toml`) and say so in their
`SPDX-License-Identifier: MIT` header. Other files are Apache-2.0; the two
Nuclei-derived checks are separately attributed in the table above:

| Plugin | Origin | Terms | What changed |
|---|---|---|---|
| `shapo_ssh_banner.rhai` | GenDec `scripts/ssh_audit.rhai` | MIT | any port whose service is SSH; protocol 1 only vs 1.99 told apart; OpenSSH major version read instead of a prefix list |
| `shapo_smb_exposure.rhai` | GenDec `scripts/smb_netbios_exposure_audit.rhai` | MIT | matches on the detected service too; severity HIGH lowered to MEDIUM; text says what was not checked |
| `shapo_remote_admin_exposure.rhai` | GenDec `scripts/rdp_vnc_exposure_audit.rhai` | MIT | matches on the detected service too; VNC confirmed from the `RFB` greeting; severity HIGH lowered to MEDIUM; text says what was not checked |
| `shapo_ssh_algorithms.rhai`, `shapo_ftp_anonymous.rhai`, `shapo_cleartext_services.rhai` | this project | Apache-2.0 | — |

The attribution is in [NOTICE](../NOTICE).

**Attribution.** EPSS data is provided by FIRST.org under CC BY 4.0. The
takeover statuses and fingerprints are adapted from "can-i-take-over-xyz" by
EdOverflow and contributors, CC BY 4.0. Any redistribution of this repository
or its images carries those obligations; keep this notice with it.

**Why identifiers only.** The exploit overlay stores CVE ids and a maturity
rung, never exploit content. That keeps the redistribution to a set of factual
identifiers and keeps the images free of exploit code — which also matters for
the scanners that would otherwise flag them.

## Application dependencies

Python and JavaScript dependencies are locked in requirement and package-lock
files. Generate an SBOM from the exact release image and treat that output as
authoritative for compliance and vulnerability review.

## Release checks

- use immutable source and image tags;
- verify published checksums/digests;
- generate SBOMs for all three images;
- scan the final image, not only manifests;
- retain third-party notices required by the actual dependency set;
- review data-source terms for GeoIP, EPSS, KEV, and any enabled passive
  discovery provider.
