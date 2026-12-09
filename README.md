# Shapoclyack

**Self-hosted external attack surface discovery and risk-based vulnerability management (EASM · CAASM · RBVM).**

[![Release](https://img.shields.io/github/v/release/onixus/Shapoclyack?include_prereleases&label=release&color=2b7489)](https://github.com/onixus/Shapoclyack/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://github.com/onixus/Shapoclyack/blob/main/requirements.txt)
[![Deploy](https://img.shields.io/badge/deploy-Kubernetes%20%2F%20Kustomize-326ce5)](k8s/README.md)
[![Images](https://img.shields.io/badge/images-ghcr.io-181717)](https://github.com/onixus?tab=packages&repo_name=Shapoclyack)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Findings stay attached to a persistent asset, not a transient IP. A closed ticket is not a verified fix: the detectors that saw the issue look again. Scanning scope is explicit and fail-closed. A fresh install runs no scan until a tenant administrator approves the scope.

**[Install](#choose-an-installation)** · **[For CISO](#for-a-ciso)** · **[For engineers](#for-a-security-engineer)** · **[Wiki (RU)](docs/wiki/README.md)** · **[Docs](docs/README.md)** · **[Русская версия](README.ru.md)** · **[Changelog](CHANGELOG.md)** · **[Roadmap](ROADMAP.md)**

> These pages describe `main` (`0132a9ce`, after PR #705). The release being prepared is [`shapoclyack-0.52-1209`](docs/releases/0.52-1209.md) (2026-12-09): Pulse moves to signed `v1.6.1` (a version-string and NOTICE bump over `v1.6.0`; findings must not move), database head `0108_product_licenses`, no new migrations since `0.51-1129`. Its images are not published yet. The latest published install remains [`shapoclyack-0.51-1129`](https://github.com/onixus/Shapoclyack/releases/tag/shapoclyack-0.51-1129) with Pulse `v1.6.0`. Read the [release notes](docs/releases/0.52-1209.md) before treating this tree as that install.

## Choose an installation

| You need | Start here | You must already have |
|---|---|---|
| One Linux server, no build | [Server install (RU)](docs/server-install.ru.md) | Linux amd64/arm64, Python 3.9+, Docker Engine, Compose v2, an HTTPS reverse proxy |
| A local lab that builds images | [Getting started](docs/getting-started.md) | Docker, kind, kubectl, OpenSSL, ≥ 4 GB free RAM, access to Pulse `v1.6.1` releases |
| A cluster | [Kubernetes](k8s/README.md), [Helm](docs/helm.md) | A cluster, registry access, secrets and storage for the chosen profile |

Scan only infrastructure you own or are authorized to assess.

**Sensor** and **Agent** are different nodes. A sensor (`agent/worker.py`, API resource `agents`, `agent_kind = scanner`) claims scan jobs. The Lariska Agent (`agent_kind = endpoint`) only submits host inventory and never claims jobs.

### One Linux server

Copy `scripts/install-server.py` alone — a checkout is not required — then:

```bash
sudo python3 scripts/install-server.py prepare --url https://scan.example.test
# Read /opt/shapoclyack/compose.json, then:
sudo python3 scripts/install-server.py start
```

`prepare` writes configuration and secrets and does not need Docker. `start` pulls digest-pinned images, dumps PostgreSQL, runs migrations and waits for `/readyz`. The API is offline for that window. TLS, the initial `admin` password, backups and upgrades are in the [server guide](docs/server-install.ru.md). `install` does prepare and start in one step.

Upgrading an existing directory is not `--image` on a second `install`. `install` refuses to overwrite the directory. Save `compose.json`, replace only `services.api.image` with `tag@sha256:<digest>`, then run `start`. Pin the [0.51-1129 index digests](docs/releases/0.51-1129.md). A tag alone can move. `latest` is rejected.

### Local evaluation

```bash
git clone https://github.com/onixus/Shapoclyack.git
cd Shapoclyack
scripts/dev-up.sh
curl --fail --cacert .dev-tls/ca.crt https://127.0.0.1:8080/api/health
```

Trust `.dev-tls/ca.crt`, then open **https://127.0.0.1:8080**. Use `127.0.0.1`, not `localhost`. Demo accounts, scope approval and the first scan are in [Getting started](docs/getting-started.md). Tear down with `scripts/dev-down.sh`.

## For a CISO

The product answers four governance questions. It does not replace a risk committee, and a control mapping is not a certification.

| Question | Where to look | What "done" means |
|---|---|---|
| What is exposed, and who owns it? | Home `/`, assets | An asset keeps its history across IP changes. Unowned assets (`owner_email` empty) are a governance gap, not a clean inventory. |
| Which issues are actually being exploited? | `/threats` (tab under Vulnerabilities) | CISA KEV, EPSS and FSTEC BDU identifiers sit next to observed findings. A BDU row without a CVE does not create a finding. |
| Did the fix land, or only the ticket? | `/adoption`, `/campaigns` | `machine_verified = true` means every observing detector looked again. `endpoint_unreachable` closes the port from that vantage and stays `machine_verified = false`. |
| What can we show an auditor? | `/reports`, `/compliance` | Factory kinds are `executive`, `technical` and `compliance`. A signed evidence package is a separate export, not a fourth factory kind. |

Regulatory coverage that the report factory actually builds: FSTEC orders № 117 (GIS), № 21 (personal-data systems) and № 239 (CII), technical observations for 187-FZ pointing at measures in orders № 235 and № 239, and GOST R 57580.1-2017. Orders № 17 and № 31, and a standalone NIST CSF 2.0 / SP 800-53 report, are **not** in the catalogue. Treat the [FSTEC certification roadmap](docs/fstec-certification.ru.md) as a gap plan, not as a certificate.

Role playbooks, the operating regulation and a 12-week rollout are in the [Russian wiki](docs/wiki/README.md). Start with [CISO scenarios](docs/wiki/scenarios-ciso.md).

## For a security engineer

| Task | Guide |
|---|---|
| Approve scope, run a scan, read a run | [Getting started](docs/getting-started.md), [operations](docs/operations.md) |
| Triage, SLA, verification, risk acceptance | [Vulnerability lifecycle](docs/vulnerability-lifecycle.md) |
| Group the same issue and track a fleet fix | [Problems and campaigns](docs/remediation-campaigns.md) |
| Pulse probes, Rhai plugins, what a probe can prove | [Pulse backend](docs/pulse-backend.md) |
| Endpoint packages, backports, MSRC | [Software CVE matching](docs/software-cve-matching.md) |
| Likelihood and impact as separate axes | [Risk scoring](docs/risk-scoring.md) |
| Tenants, RBAC, MFA, OIDC, SAML SLO, SCIM, tokens | [API and RBAC](docs/api-and-rbac.md) |
| Remote sensors (not Lariska) | [Sensor install](docs/operations.md#sensor-installation-and-upgrade) |
| Optional AI operator and read-only MCP | [Operator](docs/local-operator.md), [providers](docs/local-operator-providers.md), [MCP](docs/mcp.md) |
| Console routes and themes | [Web UI](docs/ui.md) |

Day-to-day paths in the console: **Scans → External / Internal** (`/scans/external`, `/scans/internal`), **Vulnerabilities** (problems, campaigns and KEV are tabs, not separate top-level apps), **Reports**, **Adoption**. The [engineer playbook](docs/wiki/scenarios-security-engineer.md) walks those screens in Russian.

Closed-loop, short form:

```mermaid
flowchart LR
    A["Discover<br/>authorized scan"] --> B["Track<br/>finding + owner + SLA"]
    B --> C["Remediate"]
    C --> D["Verify<br/>same detectors, same vantage"]
    D -->|every detector looked,<br/>not observed| E["CLOSED<br/>machine_verified = true"]
    D -->|observed again| F["FIXING"]
    D -->|could not see it| G["FIXING<br/>inconclusive"]
    D -->|port refused from<br/>that vantage| H["CLOSED<br/>endpoint_unreachable<br/>machine_verified = false"]
```

Plugin content, the BDU overlay and L2 neighbour limits are not part of the image. Fetch them only when that feature is in scope, and pin the plugin ref to a commit you have reviewed:

```bash
PULSE_PLUGINS_REF=<tag-or-full-commit> \
PULSE_PLUGINS_COMMIT=<40-character commit that the ref names> \
  ./scripts/fetch-pulse-plugins.sh
python3 scripts/fetch-bdu-threats.py
sudo ./scripts/neigh-table-limits.sh
```

## What ships in 0.52-1209

| Image | Contents |
|---|---|
| `ghcr.io/onixus/shapoclyack-aio` | API, Web UI and scanner |
| `ghcr.io/onixus/shapoclyack-api` | API and Web UI |
| `ghcr.io/onixus/shapoclyack-scanner` | Scanner and sensor runtime (`python -m agent`) |

All three are published for `linux/amd64` and `linux/arm64`. This tree's images contain signed Pulse `v1.6.1` and no Nmap binaries or NSE data. The published `0.51-1129` images still contain `v1.6.0`. A profile that names the Nmap backend or `nmap_timing` is rejected at load. The last release with an `-nmap` image tag is `0.47-1009-rc1`. Details: [Migrating off Nmap](docs/nmap-migration.md).

`shapoclyack-screenshot-worker` is a fourth image, same tag, no `:latest`. It is **not** in the default install. Leave screenshots off until you enable the module and set `SCREENSHOT_WORKER_URL`. See the [release notes](docs/releases/0.52-1209.md).

Index digests for `0.52-1209` are not recorded yet. Until `shapoclyack-publish` writes them, installer and manifest pins stay on [0.51-1129](docs/releases/0.51-1129.md). Pulse `v1.6.1` checksums are in `scripts/pulse-pinned.sha256`. Artifact checks: [release contract](docs/release-contract.md). Previous published release: [0.51-1129](https://github.com/onixus/Shapoclyack/releases/tag/shapoclyack-0.51-1129) ([notes](docs/releases/0.51-1129.md)). History: [CHANGELOG](CHANGELOG.md).

Two limits carried from 0.51, so they are not planned as facts:

- "10 000 hosts/hour" is a model, not a measured fleet result.
- Pulse did not change in 0.52. Do not mix a 0.52 scanner with an older Pulse, or 0.51 images with a different binary. Roll back the release as a set.

## Repository layout

| Directory | Purpose |
|---|---|
| `api/` | FastAPI control plane, services, Alembic migrations (head `0108_product_licenses`) |
| `scanner/` | Discovery and scanning pipeline |
| `agent/` | Sensor worker and updater — not the Lariska Agent |
| `recon/` | Go reconnaissance module |
| `web-next/` | Next.js operator console |
| `k8s/` | Kustomize manifests and examples |
| `scripts/` | Installers, Pulse/BDU fetchers, L2 tuning |
| `tests/` | Python tests and fixtures |
| `docs/` | Operator guides, wiki sources, release notes, ADRs |

## Development

Python 3.11 or 3.12, Node.js 26+. Dependency setup and the PostgreSQL/NATS test gate are in [Development](docs/development.md).

```bash
scripts/ci-lint.sh
python -m pytest tests/test_server_installer.py tests/test_agent_install_pins.py -q
```

Those two files check installers only. They do not prove a deployment.

Wiki sources, including `_Sidebar.md`, are reviewed in this repository. A local GitHub Wiki preview, not a publish:

```bash
scripts/publish-wiki.sh --output /tmp/shapoclyack-wiki
```

Rendering and publish rules: [documentation maintenance](docs/documentation-maintenance.md).

## Security and license

[Apache 2.0](LICENSE). Disclosure and supported versions: [security policy](.github/SECURITY.md). Dependency notices: [third-party licenses](docs/third-party.md).
