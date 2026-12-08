# Development guide

This guide defines the supported local toolchains, validation commands, and
review expectations for Shapoclyack changes.

## Toolchains

- Python 3.12 for local development; CI runs the test suite on 3.11 and 3.12
  (the loop in the `Jenkinsfile`, mirrored by the matrix in
  `.github/workflows/ci.yml`).
- Node.js 26 or newer for `web-next/` (`engines.node: ">=26"`; CI and the
  image builders use `node:26-bookworm-slim`).
- Go version declared in `recon/go.mod`.
- Docker for image, smoke, load, and end-to-end validation.
- `kubectl kustomize` or standalone Kustomize for manifest validation.

Use pinned dependency files from the repository. Do not silently upgrade a
runtime or package in an unrelated feature change.

## Python environment

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install \
  -r requirements.txt \
  -r requirements-api.txt \
  -r requirements-dev.txt
```

The images and CI install the hash-pinned `requirements*.lock` compiled from
these files instead. After editing a `requirements*.txt`, regenerate them with
`scripts/lock-python-deps.sh` (it wants the pinned uv, `uv==0.12.18`;
`OCTO_LOCK_ALLOW_UV_DRIFT=1` accepts another); `tests/test_python_locks.py`
fails until you do ([supply-chain.md](supply-chain.md#pinned-build-inputs)).

Run the baseline checks:

```bash
scripts/ci-lint.sh                             # ruff over the whole tree, pin from requirements-dev.txt
python -m compileall scanner api tests agent   # `agent/` is the sensor package (agent/worker.py)
python -m pytest
```

`scripts/ci-lint.sh` is what both pipelines and both READMEs run — one command,
one scope. The scope is the repository root rather than a package list, so a new
`scripts/*.py` cannot fall outside it the way `agent/` used to; `tests/test_ci_checks.py`
fails if any tracked `.py` does. Ruff honours `.gitignore`, so build output stays
out on its own.

The script uses `ruff` from `PATH`, falling back to `.venv/bin/ruff`, and
**refuses to run a version other than the pin** in `requirements-dev.txt` — that
refusal is what makes "a local pass means the CI lint passes" true rather than
merely likely: a `.venv` one release ahead has rules CI does not, and the failure
lands on whoever opens the PR instead of on whoever ran the lint. Reinstall the
pin, or set `OCTO_LINT_ALLOW_RUFF_DRIFT=1` to try a newer Ruff deliberately.
`--install` pip-installs the pinned version first and is meant for CI containers,
not for a checkout that already has one.

Infrastructure-dependent suites skip tests when their targets are absent.
PostgreSQL-dependent tests use `requires_postgres` from `tests/conftest.py`
and need `OCTO_POSTGRES_URL` (or `POSTGRES_URL`) pointing to a dedicated test
database migrated with `alembic -c api/db/alembic.ini upgrade head`. Test
fixtures delete stored data: never use a production or shared development
database. Inspect pytest's skipped-test summary; a green run without Postgres
does not validate tenant isolation, job concurrency, or database-backed APIs —
roughly two fifths of the suite is gated on that one variable, and
`python -m pytest --collect-only -q` with it unset prints the current count.
The NATS tests need `OCTO_NATS_URL`, and `tests/test_ssh_deploy_live.py` needs a
real `sshd`. For the latter, `tests/e2e/ssh-deploy.sh` starts one in a
container (docker and a local OpenSSH client required), reads its host key
off the server's own files, and runs the suite against it — the same thing
the CI stage `SSH deploy (live sshd)` does.

### Proving the integration suites actually ran

`pytest` exits 0 the same way whether a Postgres-backed suite passed or was
skipped wholesale, so CI cannot treat its own exit code as evidence. Set
`OCTO_REQUIRE_INTEGRATION=1` to declare the infrastructure available — which is
what `scripts/ci-pytest.sh` does, and what both pipelines run. The full run
also requires at least **85% combined coverage of `api` and `scanner`**:

```bash
OCTO_POSTGRES_URL=... OCTO_NATS_URL=... scripts/ci-pytest.sh
```

`tests/integration_gate.py` (registered by `tests/conftest.py`) then makes the
run show for it. Before collection it fails if either URL is unset. At the end it
fails if a gated suite was recognised in no test at all, if any of its tests was
skipped anyway, or if any was collected and then never executed — which is what
`-k`, `-m` and an early `-x` abort do. The summary prints
ran/skipped/never-ran/collected per suite either way.

There is deliberately no minimum test count. An earlier version of the gate
required 1000 Postgres tests against a then-current 1232: a threshold nobody
would keep right, and whose only repair when it went red — a suite legitimately
split or fixed to need no database — was to edit the threshold itself. What it
guarded against, "the mark stopped applying and the gate passed on an empty set",
is now the zero-recognised-tests check, which needs no maintenance.

A suite recognised by the wording of its skip reason means that wording is API:
rename `OCTO_POSTGRES_URL` out of `requires_postgres`'s `reason=` without
updating `INTEGRATION_SUITES` and the gate goes red naming exactly that.

Without the flag nothing changes — skipping stays the right default on a
laptop with no database, and so is the way to narrow a run:
`OCTO_REQUIRE_INTEGRATION=0 COV_FAIL_UNDER=0 scripts/ci-pytest.sh -k something` debugs one stage
without a gate it cannot satisfy.

Run the API locally:

Use a dedicated local PostgreSQL database and apply migrations before starting
the API with the development accounts:

```bash
# OCTO_POSTGRES_URL must point to your dedicated development database.
: "${OCTO_POSTGRES_URL:?Set the development PostgreSQL URL first}"
alembic -c api/db/alembic.ini upgrade head
OCTO_ENV=dev python -m api
```

This starts a plaintext API at `http://127.0.0.1:8080` when no TLS variables
are set. The SQLite settings fallback does not validate PostgreSQL locking or
tenant isolation. Without `OCTO_ENV=dev`, startup applies the production requirements
for PostgreSQL, credentials, CORS and secure refresh cookies; see
[Startup safety](configuration.md#startup-safety-octo_env).

Host, port, database, broker, authentication, and feature settings are defined
in `api/__main__.py` and `api/settings.py`. Prefer environment overrides over
editing defaults for local experiments.

## Web UI

```bash
cd web-next
npm ci
API_PROXY_TARGET=http://127.0.0.1:8080 npm run dev
```

Open <http://localhost:3000/login>. The development server proxies `/api/*` to
the configured API target. The command above targets the plaintext laptop API.
To use the HTTPS kind stand instead, trust its CA in the Node process:

```bash
NODE_EXTRA_CA_CERTS="$PWD/../.dev-tls/ca.crt" \
  API_PROXY_TARGET=https://127.0.0.1:8080 npm run dev
```

Production uses a static export served by FastAPI.

Before opening a pull request, run:

```bash
npm run format:check
npm run lint
npm run typecheck
npm run test
npm run build
```

`npm run build` is the authoritative static-export check. The development
rewrite warning for `output: "export"` is expected and does not indicate a
production routing failure.

## Scale fixtures

`tests/fixtures/scale_seed.py` populates the two stores that grow with asset
count — Postgres `assets`/`asset_identifiers` and the ClickHouse analytics
tables — so pagination, search, and the tenant-wide diff queries can be
measured at 1k, 10k, and 50k assets instead of on a handful of dev rows:

```bash
python -m tests.fixtures.scale_seed --assets 10000 \
  --postgres-url "$OCTO_POSTGRES_URL" --clickhouse-url "$OCTO_CLICKHOUSE_URL"
```

Both URLs fall back to `OCTO_POSTGRES_URL` / `OCTO_CLICKHOUSE_URL`; add
`--skip-postgres` or `--skip-clickhouse` to seed one store only. Rows are
derived from `--seed` and the asset index, so a rerun with the same arguments
is idempotent and a larger `--assets` value extends a smaller fixture rather
than replacing it — a measurement stays comparable after growing the dataset.

Clean up with the same tenant:

```bash
python -m tests.fixtures.scale_seed --purge --tenant scale-test
```

`--purge` is a tenant-scoped delete, which is why the default tenant is
`scale-test` and not `default`. Point it at a tenant holding real scan data and
that data is gone. On ClickHouse it submits an `ALTER TABLE … DELETE` mutation
and returns before the parts are rewritten, so counts settle a moment later.

This is a *data* generator. `tests/load/run.sh` is the separate network-load
harness that runs the scanner against live target containers; neither replaces
the other.

Do not point the test suite at a database holding a fixture:
`tenants.reset_for_tests()` deletes every asset row, so tests and fixtures need
separate databases or a reseed in between.

### Profiling

`tests/fixtures/scale_profile.py` times the query paths that grow with asset
count — the ClickHouse tenant-wide diff helpers and the Postgres asset list —
against an already-seeded fixture:

```bash
python -m tests.fixtures.scale_profile --assets 50000 --markdown
```

It reports wall-clock medians plus the two counts that do not depend on the
machine: ClickHouse rows/bytes read (from `system.query_log`) and Postgres
statements per call. The statement count is what catches an N+1 — those are
sub-millisecond over a local socket and dominant over a real network.

Recorded results and the conclusions drawn from them are in
[scale-profile.md](scale-profile.md).

### End-to-end API latency (#185)

`tests/fixtures/api_latency.py` hits the list/status routes named in
[slo.md](slo.md) through FastAPI (auth, serialization, the network), at several
concurrency levels, and prints p50/p95/p99 plus the server histogram:

```bash
python -m tests.fixtures.api_latency \
  --base-url http://127.0.0.1:8080 \
  --concurrency 1,8,32 --requests 40 --markdown
```

Optional `--tenant-id` selects among the caller's tenants (admin can name
`scale-test` after a `scale_seed` run). Record the table, the asset/run
counts, and the stand shape in `docs/slo.md` when you re-derive SLO 2. This
does **not** replace `tests/load/run.sh` (scanner vs live targets).

### Sizing coefficients (#337)

`tests/fixtures/scale_measure.py` measures bytes, CPU-seconds and resident
memory per asset, finding, host and request by driving the product's own code
(report stage, run projection, ClickHouse ingest transform, `python -m api`,
endpoint inventory) over the same fixtures; `tests/fixtures/scale_sizing.py`
turns the coefficients into requests, limits and volumes for a workload. Both,
and how to re-run them on a stand, are in [sizing.md](sizing.md). Point them
at a dedicated database and ClickHouse: they write under `sizing-*` tenants.

## Kubernetes and containers

Validate manifests:

```bash
bash k8s/scripts/validate-kustomize.sh
kubectl kustomize k8s/shapoclyack/overlays/dev >/dev/null
kubectl kustomize k8s/shapoclyack/overlays/prod >/dev/null
```

Examples are intentionally not applied by the base. Copy an example, replace
all placeholders, and validate the rendered output before applying it.

For changes that affect packaging or runtime dependencies, also build the
relevant image and run its smoke check. CI remains the final source of truth for
the full image, load, Trivy, and SBOM pipeline.

## Documentation workflow

Documentation is part of the implementation contract. When behavior changes:

1. update the authoritative guide listed in [the documentation index](README.md);
2. update the root README only when the project overview or primary workflow
   changes;
3. add an `Unreleased` changelog entry;
4. update roadmap status when a planned item is delivered or materially changed;
5. regenerate interface screenshots when a documented UI surface changes;
6. verify relative Markdown links, commands, file paths, image tags, and
   environment variable names;
7. distinguish behavior available on `main` from behavior available in the
   latest release tag.

Do not copy the same procedure into several files. Keep one authoritative
procedure and link to it from indexes and summaries. This prevents the usual
outcome where three guides confidently disagree with one another.

The screenshot process is documented in [ui.md](ui.md).

## Continuous integration

The full CI runs on a **local Jenkins** — `.github/workflows/ci.yml` is kept as
a manually runnable reference, its automatic triggers removed to save GitHub
Actions minutes. The macOS stages use the local SCM checkout; the Linux
`linux-amd64` stages fetch the selected immutable revision from GitHub. Push
that revision before running those stages. Confirm the Jenkinsfile revision
and every stage checkout SHA when using a build as acceptance evidence.

The required automatic check is the **PR gate**,
`.github/workflows/pr-gate.yml` (check `Python lint and unit tests`, on
`pull_request` to `main`, `merge_group` and by hand). It is deliberately cheap:
one Python 3.12 job with no PostgreSQL, NATS, images or web build —
`scripts/ci-lint.sh`, `compileall`, `scripts/ci-sdk.sh`, `scripts/ci-pytest.sh` with
`OCTO_REQUIRE_INTEGRATION=0 COV_FAIL_UNDER=0`, and `scripts/ci-npm-audit.sh`
for `web-next` against the official npm registry. The database suites skip
there and the 85% coverage gate is about the run that includes them. The npm
audit fails that same required check when a production dependency has a known
advisory; it does not build the console. The gate proves
less than Jenkins and does not replace it; see
[`.github/PR_GATE.md`](../.github/PR_GATE.md). Python 3.11 is not run in the
gate. Helm and kubectl are required in this runner (`OCTO_REQUIRE_HELM=1`)
for chart parity tests. A separate path-filtered
[Helm workflow](../.github/workflows/helm-chart.yml) runs chart lint/render/parity
checks on relevant PRs and pushes; see [the chart guide](helm.md).
`ruff.toml` sets `target-version = "py311"`, the oldest version in the
Jenkins matrix, so Ruff rejects 3.12-only syntax on the gate's 3.12 runner.
`tests/test_pr_gate.py` compares the workflow's triggers, permissions and
commands against the expected ones in full, so `|| true`, `continue-on-error`
or a widened token fails it.

**The checks themselves live in `scripts/`, not in any pipeline.** Lint, the
test run, the web-next gate and the Semgrep scan are `scripts/ci-lint.sh`,
`scripts/ci-pytest.sh`, `scripts/ci-web.sh` and `scripts/ci-semgrep.sh`, and
the Jenkinsfile and `ci.yml` both call them; the PR gate calls the first two,
checks the generated SDK with `scripts/ci-sdk.sh`, and audits `web-next`
dependencies with `scripts/ci-npm-audit.sh` (also invoked from `ci-web.sh`).
Spelled out twice they had drifted — Ruff `0.15.22` here against `0.15.20`
there, `agent/` linted by neither, Semgrep and the Prometheus-rules validation
in Jenkins only. `tests/test_ci_checks.py` fails if a pipeline starts spelling
any of this out again.

What still differs, on purpose:

| | Jenkins | `ci.yml` |
|---|---|---|
| Python matrix | parallel, one checkout on `linux-amd64`, run as the agent's account | parallel `strategy.matrix` |
| Image build | native `linux/arm64`, daemon cache | `docker/build-push-action`, `type=gha` cache |
| Load test | `tests/load/run.sh` from the Jenkinsfile | `.github/actions/synthetic-load-test` |
| `SSH deploy (live sshd)` | present | **absent** — no ported equivalent |
| DAST (ZAP) | `scripts/ci-dast.sh` against the API image built in the same job, on an internal network | the same script, in the image job |
| web-next build directory | copied off the VirtioFS workspace | built in place |
| Where checks run | checkout to web gate on `linux-amd64` (Arch node 192.168.68.127), image stages on the Mac | GitHub runners |

So the stage lists are close but not identical: compare them before treating a
run of one as a run of the other.

| Job | Builds | Notes |
|-----|--------|-------|
| `shapoclyack (branches)` | every branch, `main` included | Multibranch. Excludes `worktree-agent-*`. Answers `notifyCommit` and re-indexes every 5 minutes |
| `shapoclyack` | — | **Paused.** Kept for the build 1–33 history; `main` moved to the multibranch job |
| `shapoclyack-publish` | manual, parameterized | Pushes images to GHCR (`Jenkinsfile.publish`) |

Every branch is built **before** the merge. Until 2026-08-26 only `main` was
built, and the job had been left pointed at a feature branch, so a green run
said nothing about `main` — [#248](https://github.com/onixus/Shapoclyack/pull/248).

### What differs between a branch build and `main`

The load test runs **only on `main`**. A branch
build exists to catch a regression before the merge, not to re-measure load.
The guard keys on `BRANCH_NAME`, which only a multibranch job sets, so a
single-branch job would still run it.

### Rules the Jenkinsfile has to keep

**Docker resource names must be unique per job, not per build number.** Every
multibranch job numbers from `#1`, so a name built from `BUILD_NUMBER` alone
collides across branches. The visible half is a network name clash; the
dangerous half is the image tag, where two builds overwrite each other's image
and the verification stages then check whichever finished last — green, against
the wrong artifact. `CI_SLUG` carries `JOB_NAME` too. `disableConcurrentBuilds()`
does not help: it is per job.

**`${IMAGE_TAG}` inside `sh '''…'''` is not interpolated by Groovy.** Single
quotes leave it to the shell, which has no such variable, and the tag silently
becomes empty. Either use `sh """…"""` or pass the value through `withEnv`.

**DAST.** `scripts/ci-dast.sh` stands the API image of the same build up next
to Postgres and points OWASP ZAP's packaged API scan at its OpenAPI document.
The network is created `--internal`, so the stand has no route to the agent's
LAN, the controller or the internet, and the API is started with
`OCTO_ALLOW_SCAN_START=false`: the product scans other networks, and a scan of
the product must not become one of those. The scan authenticates once as the
seeded dev admin — the same published account the test suite uses — and replays
that bearer on every request except the routes that end the session. It does
not follow links out of the spec. The stand sets `OCTO_RATE_LIMIT_ENABLED=false`:
the scan is one principal, and a 429 in the middle of a boolean check is a
different body, which ZAP scores as SQL injection. ZAP's own exit code is the gate, warnings
included, and a bearer that `/api/auth/me` refuses after the scan fails the
run as well. `zap-report.html` / `zap-report.json` are archived either way. It runs on `main` and on branches: unlike the load test it
is a regression check, not a measurement. The scanner image is
`ghcr.io/zaproxy/zaproxy:stable`, pinned by digest in the script and in the
Jenkinsfile. The active scan is capped at 15 minutes (`DAST_MINUTES`); a rule
that has not finished by then is stopped and the findings so far are still
gated.

**Image vulnerability gate.** Jenkins and GitHub CI fail on fixable HIGH or
CRITICAL vulnerabilities. Jenkins scans scanner, API and all-in-one images;
GitHub CI scans its scanner image. The full Trivy reports retain unfixed findings;
`--ignore-unfixed` only applies to the blocking pass. The exception file is
empty. Python package installers are build-only: runtime images remove pip and
ensurepip after installing locked dependencies. Live scanner smoke tests mount
separately prepared, hash-checked pytest libraries and run as the image's normal
nonroot user, without replacing production dependencies.

**Shared caches must be per job.** Trivy takes a lock on its cache directory, so
the single `trivy-db` volume every build mounted made two branch builds kill each
other with `Failed to acquire cache or database lock`. The cache now lives in the
workspace, which is already per job. This is the same class as the shared image
tag: one resource, many jobs. Before adding any named volume, ask what happens
when two branches build at once.

**Checkout, lint, SAST, tests and the web gate run on `linux-amd64`**, the
Arch node at 192.168.68.127, not on the Mac controller, where two 26-minute pytest cells shared
the Docker VM and VirtioFS with every other build and branches queued for an
executor before their first stage. The job's SCM path is the Mac working copy,
which does not exist on Linux, so those stages skip the implicit checkout and
check out the same revision from GitHub (`scm.branches` and `scm.extensions`
carry it): **a commit has to be pushed** before its build can get past
`Checkout from GitHub`. The node is exclusive. The
`Linux node` stage gives it 10 minutes and then fails the build; nothing falls
back to the Mac, because a green build that skipped the tests is worse than a
red one. kubectl is not installed there: the Tests stage copies it out of a
pinned `registry.k8s.io/kubectl` image for the k8s render.

**The Python matrix runs in parallel, from one checkout.** When the two cells
ran in parallel on the Mac they each took their own workspace and cloned the
repository at the same time, and that clone failed intermittently with
`inflate: data stream error`, taking the whole build down while the other cell
passed. What it is *not*: the source repository (`git fsck` clean) and not pack
size — it recurred at 154 objects with `depth 1` in effect. Twelve controlled
attempts across host and container, bind-mounted and container filesystem,
parallel and serial, produced no failure at all, so **the cause is still
unidentified**. The matrix became a sequential loop then. On `linux-amd64`
there is still one clone; each cell gets its own directory (`<workspace>@py3.x`)
filled with `git archive` of it, because the cells share nothing else and
`.coverage` lives in pytest's working directory.

**The suite runs as the agent's account, not root.** pip installs into the
image's system `site-packages` as root, then `setpriv` drops to the
workspace's owner for `compileall` and `scripts/ci-pytest.sh`, which is what a
GitHub runner does. Some tests set up trees another account owns and cannot
run as root; the stage refuses to run when the workspace is owned by root.
Root-owned leftovers (pip's, the `find` cleanup's) are removed by the same
image as root at the start of the next build, not by `deleteDir()`.

The container-side sequence lives in `scripts/ci-jenkins-tests.sh`: validate
workspace ownership, install locked dependencies, compile, wait for PostgreSQL
and JetStream, migrate, then invoke `scripts/ci-pytest.sh`. An exhausted service
wait fails the cell before migrations or tests. Jenkins owns the isolated
workspaces, containers, networks and per-version reports; the shared pytest
script owns coverage and integration gates. Both Python versions still run
the complete suite with the existing coverage threshold.

CI regression tests are grouped by responsibility:

- `tests/test_ci_checks.py`: shared scripts and pipeline wiring.
- `tests/test_integration_gate.py`: actual pytest sessions proving that missing,
  skipped or deselected integration suites cannot pass the gate.
- `tests/test_ci_k8s.py`: rendered manifests and required Kubernetes contracts.
- `tests/test_ci_jenkins_runner.py`: cell setup, readiness exhaustion, privilege
  drop, report variables and failure propagation, without Docker or root.

Run these four modules together for a focused orchestration check. This does
not replace the full Jenkins matrix or exercise Docker/Groovy orchestration.

**A Jenkins step starts with SIGHUP and SIGINT ignored** (durable-task runs it
under `nohup`, in the background), and processes inherit that. A shell cannot
trap a signal that was ignored when it started, so a test that sends `^C` or a
hangup to a script has to reset the disposition in a launcher first — see
`_UPDATE_SCRIPT` in `tests/test_sensor_bundle.py` and the restore test in
`tests/test_disaster_recovery.py`. Such a test passes on a terminal and fails
only in Jenkins.

Clones are also shallow (`depth 1`). That was tried as a fix for the above and
did not work — it is kept only because it is faster. If a stage ever needs real
history, give that stage its own checkout rather than deepening every clone.

### Reading a run without the UI

There is no API token on this controller. Read `JENKINS_HOME` directly:

```bash
J=~/jenkins_home/jobs/shapoclyack-branches/branches/main/builds
sed 's/\x1b\[8m.*\x1b\[0m//g' "$J/<n>/log" | sed 's/\x1b\[[0-9;]*m//g'
```

The first stage **not** marked `skipped due to earlier failure(s)` is the one
that failed. `skipped due to when conditional` is a different thing entirely —
that stage was excluded on purpose.

Force a poll without a commit:

```bash
curl -s --get --data-urlencode "url=$PWD" http://localhost:8081/git/notifyCommit
```

## Pull request structure

Keep changes reviewable:

- one primary concern per pull request;
- separate mechanical renames from behavior changes when practical;
- explain compatibility and migration impact;
- include the exact validation performed;
- call out checks that require CI or external infrastructure;
- avoid drive-by formatting outside the changed area.

A useful pull request description includes:

```text
Summary
Why
Behavior and compatibility
Security or tenancy impact
Validation
Follow-up work
```

## Review checklist

### Correctness

- tests cover the changed contract and important failure paths;
- schemas, API responses, and generated or handwritten client types remain
  aligned;
- timeouts, retries, and concurrency are bounded;
- cleanup paths are deterministic and idempotent;
- database migrations have a single head and a documented rollback strategy.

### Security and tenancy

- tenant context is derived and enforced server-side;
- role checks are explicit at the protected operation;
- cross-tenant identifiers do not leak through distinguishable errors;
- secrets and credentials are not logged, committed, or embedded in examples;
- remote inputs, archives, paths, and URLs are validated before use;
- containers and Kubernetes workloads retain least privilege.

### Operations

- logs identify the failed component and action without exposing sensitive data;
- metrics and health checks still describe actual readiness;
- deployment and upgrade paths remain reproducible;
- retention, backup, and recovery behavior is documented when storage changes;
- documentation matches the code being merged, not an intended future state.
