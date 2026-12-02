#!/usr/bin/env bash
#
# ci-semgrep.sh: the SAST quality gate.
#
# Two passes on purpose:
#   1. every severity, --no-error, JSON to a file. WARNING and INFO findings
#      have to be visible in the artifact without blocking anyone.
#   2. --severity ERROR --error. The gate is the exit code, not a JSON parse:
#      fewer moving parts between a finding and a red build.
#
# It runs early in the pipeline for the same reason: an ERROR finding fails the
# build in a couple of minutes instead of after an hour of image builds.
#
# Until this script existed the stage lived only in the Jenkinsfile, which is
# the one place docs/development.md called out as unmatched in the reference
# workflow. Both now call this.
#
# The mount is the sharp edge. `docker run -v X:/src` is resolved by the daemon,
# so X has to be a path on the *host* running that daemon. Today both callers
# run on the host and the repository root is right; the moment this stage is
# wrapped in `docker { image ... }` like its neighbours in the Jenkinsfile, the
# root becomes a path inside the container and the daemon mounts whatever it
# finds under that name on the host. A wholly absent path semgrep catches itself
# ("Detected Docker environment without a code volume", exit 2) — but a path
# that exists and is not this repository does not: measured, mounting an
# unrelated directory with one .py in it prints "Ran 19 rules on 1 file:
# 0 findings" and exits 0. A silently green SAST stage is the worst kind of
# green, so the mount is probed before either pass and the caller can name the
# host path explicitly.
#
# Usage: scripts/ci-semgrep.sh [host-root]
#   host-root  Path the *daemon* should mount. Default: SEMGREP_HOST_ROOT, else
#              the repository root (correct when docker runs on this machine).
#
#   SEMGREP_IMAGE   Scanner image. Default: semgrep 1.177.0 pinned by digest
#                   (#313); :latest gave each run whichever engine was newest.
#   SEMGREP_JSON    Report path, relative to the repo root. Default: semgrep.json
#   SEMGREP_TIMEOUT Per-rule per-file timeout in seconds. Default: 60.
#                   Semgrep's own default is 5, and 0 means no limit. A positive
#                   integer is required so one rule cannot hang the stage.
#                   api/db/models.py is a large generated module; the taint rule
#                   python.lang.security.audit.dangerous-system-call-tainted-env-args
#                   has already timed out at 5s on the CI packs. --no-error still
#                   exits 0 when that happens, and the text summary says the
#                   scan succeeded. The JSON report is checked afterwards: an
#                   error of type Timeout (or TimeoutDuringInterfile) fails
#                   this script. Other engine errors, including the parse
#                   errors in vendored tools and Helm templates, stay non-blocking.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

HOST_ROOT="${1:-${SEMGREP_HOST_ROOT:-${ROOT_DIR}}}"
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.177.0@sha256:acaac22ffc7b7cc5926de0751b223bce0b2491c33d18422fa72f632c78d81198}"
SEMGREP_JSON="${SEMGREP_JSON:-semgrep.json}"
# Twelve times Semgrep's 5s default. Measured alone on Semgrep 1.179 the
# models.py taint rule finishes in about two seconds; 60s is the headroom for
# the same rule beside p/security-audit, p/secrets and p/python, and it is
# still a cap. Semgrep treats 0 as unlimited, which is refused below.
SEMGREP_TIMEOUT="${SEMGREP_TIMEOUT:-60}"
RULES=(--config p/security-audit --config p/secrets --config p/python)

if ! [[ "${SEMGREP_TIMEOUT}" =~ ^[1-9][0-9]*$ ]]; then
  echo "[sast] SEMGREP_TIMEOUT must be a positive integer number of seconds; Semgrep treats 0 as unlimited" >&2
  exit 1
fi

# A file every checkout has and no stray directory does. If it is not visible
# inside the mount, /src is not this repository.
MOUNT_PROBE="requirements-dev.txt"

run_semgrep() {
  docker run --rm -v "${HOST_ROOT}":/src -w /src "${SEMGREP_IMAGE}" semgrep scan "$@"
}

echo "[sast] mount: ${HOST_ROOT} -> /src"
if ! docker run --rm --entrypoint sh -v "${HOST_ROOT}":/src "${SEMGREP_IMAGE}" \
  -c "test -f /src/${MOUNT_PROBE}"; then
  echo "[sast] ${HOST_ROOT} does not appear inside the container: no /src/${MOUNT_PROBE}." >&2
  echo "[sast] the daemon resolves -v against its own host. If this stage now runs" >&2
  echo "[sast] in a container, pass the host workspace path: scripts/ci-semgrep.sh \"\$WORKSPACE\"" >&2
  exit 1
fi

echo "[sast] full report -> ${SEMGREP_JSON}"
run_semgrep "${RULES[@]}" --metrics=off --timeout "${SEMGREP_TIMEOUT}" --no-error --json --output "${SEMGREP_JSON}"

echo "[sast] quality gate: fail on ERROR"
# Captured rather than left to `set -e` so a red ERROR pass still reaches the
# timeout gate. The gate's exit status wins only when this pass is clean, so
# an ERROR finding keeps the exit code Semgrep gave it.
error_gate_status=0
run_semgrep "${RULES[@]}" --metrics=off --timeout "${SEMGREP_TIMEOUT}" --severity ERROR --error || error_gate_status=$?

# --no-error and --severity ERROR both exit 0 when a rule times out. The
# report written above is the record. Only a Timeout error fails closed;
# parse errors are left for a person to read in the artifact.
if [[ "${SEMGREP_JSON}" = /* ]]; then
  report_on_host="${SEMGREP_JSON}"
else
  report_on_host="${HOST_ROOT}/${SEMGREP_JSON}"
fi
echo "[sast] timeout gate: ${report_on_host}"
timeout_gate_status=0
if ! command -v python3 >/dev/null 2>&1; then
  echo "[sast] python3 is required to reject semgrep rule timeouts in ${report_on_host}" >&2
  timeout_gate_status=1
else
  python3 "${ROOT_DIR}/scripts/semgrep_timeout_gate.py" "${report_on_host}" || timeout_gate_status=$?
fi

if (( error_gate_status != 0 )); then
  exit "${error_gate_status}"
fi
exit "${timeout_gate_status}"
