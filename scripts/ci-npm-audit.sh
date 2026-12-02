#!/usr/bin/env bash
#
# ci-npm-audit.sh: audit web-next dependencies against the official npm registry.
#
# A developer npmrc may point at a mirror. This gate always asks
# registry.npmjs.org so the advisory database is the public one, and it does
# not lower the audit level or ignore a finding.
#
# `--omit=dev` fails the process when a production dependency has a known
# advisory. The full audit runs after that and fails on dev-only advisories
# too, so they stay visible instead of being silenced.
#
# Usage: scripts/ci-npm-audit.sh [dir]   (default: <repo>/web-next)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB_DIR="${1:-${ROOT_DIR}/web-next}"
REGISTRY="https://registry.npmjs.org"

if [[ ! -f "${WEB_DIR}/package-lock.json" ]]; then
  echo "[web] no package-lock.json in ${WEB_DIR}" >&2
  exit 1
fi

cd "${WEB_DIR}"
echo "[web] npm audit (production) via ${REGISTRY}"
npm audit --omit=dev --registry="${REGISTRY}"
echo "[web] npm audit (all dependencies) via ${REGISTRY}"
npm audit --registry="${REGISTRY}"
