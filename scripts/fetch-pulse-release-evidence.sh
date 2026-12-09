#!/usr/bin/env bash
# Fetch the Pulse evidence a Shapoclyack publish hands to the customer (#340).
#
# GenDec stays private. The owner supplies the binary and the source on request;
# a publish still has to carry the release's own checksums.txt, its keyless
# cosign bundle, the release notes, and an SPDX SBOM. The first three come from
# the GenDec release. The SBOM does not: release.yml does not upload one, so
# this script builds SPDX 2.3 from the tag's packaging/generate_sbom.sh.
#
#   GH_TOKEN=… scripts/fetch-pulse-release-evidence.sh v1.6.0 dist/pulse-evidence
#   scripts/fetch-pulse-release-evidence.sh --verify-checksums v1.6.0 checksums.txt scripts/pulse-pinned.sha256
#
# No gh and no cargo on the agent. Downloads go through scripts/pulse-release-lib.sh
# (curl, the same private-release path as install-pulse.sh). The SBOM generator
# is still the tag's own script. If cargo is on PATH it runs there; otherwise
# cargo metadata runs in the pinned Rust image below and the generator only
# replays that JSON. python3 and git are required either way. The token needs
# contents:read on onixus/GenDec and is never placed in a URL or traced.
#
# Jenkinsfile.publish sets TMPDIR to a directory under $WORKSPACE. The docker
# daemon there is the host's, so a /tmp path inside the controller does not
# exist on the daemon. Nothing here is a substitute for the pin in
# scripts/pulse-pinned.sha256: checksums.txt is recorded beside it, not trusted
# instead of it.
set -euo pipefail

# Index digest of library/rust:1.98.1-bookworm, the toolchain GenDec release.yml
# uses for v1.6.1. Cargo 1.83 cannot parse edition2024 (cpufeatures 0.3.0),
# so a publish that still pinned 1.83 died in Pulse evidence before any image
# build. Bump this when a Pulse tag needs a newer compiler than this image.
RUST_IMAGE='rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e'

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/pulse-release-lib.sh
. "${ROOT}/scripts/pulse-release-lib.sh"

verify_released_checksums() {  # verify_released_checksums <version> <checksums> <pins>
  python3 - "$1" "$2" "$3" <<'PY'
import sys
version, checksums_path, pins_path = sys.argv[1:]

def fields(path):
    for number, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.split("#", 1)[0].strip()
        if line:
            yield number, line.split()

def pins(path):
    found = {}
    for number, parts in fields(path):
        if len(parts) != 3 or len(parts[2]) != 64:
            raise SystemExit(f"{path}:{number}: not '<version> <platform> <sha256>'")
        found[(parts[0], parts[1])] = parts[2]
    return found

def checksum_basename(field):
    # sha256sum -b prefixes the name with '*'. install-pulse.sh and pulse-pin.sh
    # strip it; a parser that does not will miss every platform.
    name = field[1:] if field.startswith("*") else field
    return name.rsplit("/", 1)[-1]

def checksums(path):
    found = {}
    for number, parts in fields(path):
        if len(parts) != 2:
            raise SystemExit(f"{path}:{number}: not '<sha256> [*]<path>'")
        digest, name = parts
        base = checksum_basename(name)
        prefix = f"pulse-{version}-"
        if not base.startswith(prefix) or not base.endswith(".tar.gz"):
            continue
        platform = base[len(prefix):-len(".tar.gz")]
        found[(version, platform)] = digest
    return found

pinned = {key: digest for key, digest in pins(pins_path).items() if key[0] == version}
if not pinned:
    raise SystemExit(f"{pins_path} has no pins for {version}")
released = checksums(checksums_path)
for key, digest in sorted(pinned.items()):
    got = released.get(key)
    if got != digest:
        raise SystemExit(
            f"checksums.txt {key[1]} is {got or 'missing'}, pin is {digest}"
        )
print(f"checksums.txt agrees with the pin for {len(pinned)} {version} platform(s)")
PY
}

if [[ "${1:-}" == "--verify-checksums" ]]; then
  verify_released_checksums "${2:?version}" "${3:?checksums}" "${4:?pins}"
  exit 0
fi

VERSION="${1:?usage: fetch-pulse-release-evidence.sh vX.Y.Z OUTDIR}"
OUT="${2:?usage: fetch-pulse-release-evidence.sh vX.Y.Z OUTDIR}"
REPO="${PULSE_GITHUB_REPO:-onixus/GenDec}"
TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"

case "$VERSION" in
  v[0-9]*) ;;
  *) echo "Pulse version must look like v1.6.0, got ${VERSION}" >&2; exit 2 ;;
esac
if [[ -z "$TOKEN" ]]; then
  echo "GH_TOKEN or GITHUB_TOKEN with contents:read on ${REPO} is required" >&2
  exit 2
fi
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }
command -v git >/dev/null || { echo "git is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/pulse-evidence.XXXXXX")"
tmp="$work"
trap 'rm -rf "$work"' EXIT

echo "==> ${REPO} ${VERSION}: release notes"
rc=0
http_get "https://api.github.com/repos/${REPO}/releases/tags/${VERSION}" "${tmp}/release.json" \
  -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/vnd.github+json" || rc=$?
if [[ "$rc" != 0 ]]; then
  echo "could not read release ${VERSION} from ${REPO}" >&2
  exit 1
fi
release_json="$(cat "${tmp}/release.json")"
python3 - "$tmp/release.json" "$VERSION" "$OUT/pulse-release-notes.json" <<'PY'
import json, sys
src, version, dest = sys.argv[1:]
doc = json.load(open(src, encoding="utf-8"))
notes = str(doc.get("body") or "")
if doc.get("tag_name") != version:
    raise SystemExit(f"release notes tag is {doc.get('tag_name')!r}, expected {version}")
if not notes.strip():
    raise SystemExit("release notes are empty")
json.dump(
    {"tag": doc["tag_name"], "name": doc.get("name"), "published": doc.get("published_at"), "notes": notes},
    open(dest, "w", encoding="utf-8"),
)
print(f"notes={len(notes)} chars tag={doc['tag_name']}")
PY

echo "==> ${REPO} ${VERSION}: checksums"
fetch_asset "checksums.txt" "${OUT}/checksums.txt"
fetch_asset "checksums.txt.cosign.bundle" "${OUT}/checksums.txt.cosign.bundle"
test -s "${OUT}/checksums.txt"
test -s "${OUT}/checksums.txt.cosign.bundle"
verify_released_checksums "$VERSION" "${OUT}/checksums.txt" "${ROOT}/scripts/pulse-pinned.sha256"

pinned_platform() {  # pinned_platform <version> <platform> <pins>
  awk -v v="$1" -v p="$2" '
    /^[[:space:]]*(#|$)/ { next }
    $1 == v && $2 == p { print $3; exit }
  ' "$3"
}

echo "==> SPDX SBOM from ${REPO}@${VERSION} packaging/generate_sbom.sh"
askpass="${work}/askpass"
cat > "$askpass" <<'EOF'
#!/bin/sh
case "$1" in
  Username*) printf '%s\n' x-access-token ;;
  *) printf '%s\n' "$GIT_TOKEN" ;;
esac
EOF
chmod 700 "$askpass"
GIT_ASKPASS="$askpass" GIT_TOKEN="$TOKEN" GIT_TERMINAL_PROMPT=0 \
  git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "$work/src"
if [[ ! -f "$work/src/packaging/generate_sbom.sh" ]]; then
  echo "packaging/generate_sbom.sh is not in ${REPO}@${VERSION}; refusing to invent an SBOM" >&2
  exit 1
fi

# generate_sbom.sh writes target/pulse-<crate>.spdx.json relative to cwd and
# does not honour CARGO_TARGET_DIR. Metadata therefore has to land in the
# clone, and the clone has to be writable: a :ro mount makes the generator
# fail, and a /tmp/target inside the container is invisible to the cp below.
build_sbom_without_cargo() {
  command -v docker >/dev/null 2>&1 || {
    echo "cargo is not installed and docker is not available; cannot build the Pulse SBOM" >&2
    exit 2
  }
  echo "==> cargo metadata via ${RUST_IMAGE}"
  mkdir -p "$work/src/target"
  docker run --rm \
    -v "$work/src:/src" \
    -w /src \
    -e CARGO_HOME=/tmp/cargo \
    -e CARGO_TARGET_DIR=/src/target \
    "$RUST_IMAGE" \
    cargo metadata --locked --format-version 1 > "$work/src/target/metadata.json"
  mkdir -p "$work/bin"
  cat > "$work/bin/cargo" <<EOF
#!/bin/sh
if [ "\$1" = "metadata" ]; then
  cat "$work/src/target/metadata.json"
  exit 0
fi
echo "only cargo metadata is replayed; this agent has no compiler" >&2
exit 1
EOF
  chmod 700 "$work/bin/cargo"
  (cd "$work/src" && PATH="$work/bin:$PATH" bash packaging/generate_sbom.sh)
}

if command -v cargo >/dev/null 2>&1; then
  (cd "$work/src" && bash packaging/generate_sbom.sh)
else
  build_sbom_without_cargo
fi
cp "$work/src"/target/pulse-*.spdx.json "$OUT/pulse-${VERSION}.spdx.json"
python3 - "$OUT/pulse-${VERSION}.spdx.json" "$VERSION" <<'PY'
import json, sys
path, version = sys.argv[1:]
doc = json.load(open(path, encoding="utf-8"))
if doc.get("spdxVersion") != "SPDX-2.3":
    raise SystemExit(f"{path}: not SPDX-2.3")
packages = doc.get("packages") or []
if len(packages) <= 1 or not doc.get("relationships"):
    raise SystemExit(f"{path}: SBOM has no dependency tree")
names = {pkg.get("name") for pkg in packages}
if "pulse" not in names:
    raise SystemExit(f"{path}: workspace package pulse is missing")
print(f"sbom={path} packages={len(packages)} version_arg={version}")
PY

# The installer copies only the pulse binary out of the tarball. The notices
# that have to travel with that binary are the tarball's third-party-licenses
# tree plus Cargo.toml's MIT declaration. One pinned platform is enough: the
# notices are not arch-specific. Prefer linux-amd64, the platform a publish
# always builds.
notice_asset=""
for candidate in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  if [[ -n "$(pinned_platform "$VERSION" "$candidate" "$ROOT/scripts/pulse-pinned.sha256")" ]]; then
    notice_asset="pulse-${VERSION}-${candidate}.tar.gz"
    break
  fi
done
if [[ -z "$notice_asset" ]]; then
  echo "no pinned platform for ${VERSION}; cannot take the Pulse notice from a reviewed tarball" >&2
  exit 1
fi
echo "==> Pulse notice from ${notice_asset}"
notice_tmp="${work}/tarball"
mkdir -p "$notice_tmp"
fetch_asset "$notice_asset" "${notice_tmp}/${notice_asset}"
python3 - "$VERSION" "$notice_asset" "$notice_tmp/${notice_asset}" \
  "$ROOT/scripts/pulse-pinned.sha256" "$OUT/pulse-notice.txt" <<'PY'
import hashlib
import sys
import tarfile
from pathlib import Path

version, asset, tarball, pins_path, dest = sys.argv[1:]
platform = asset.removeprefix(f"pulse-{version}-").removesuffix(".tar.gz")
pinned = None
for number, raw in enumerate(Path(pins_path).read_text(encoding="utf-8").splitlines(), 1):
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    parts = line.split()
    if len(parts) != 3:
        raise SystemExit(f"{pins_path}:{number}: not '<version> <platform> <sha256>'")
    ver, plat, digest = parts
    if ver == version and plat == platform:
        pinned = digest
        break
if pinned is None:
    raise SystemExit(f"no pin for {version} {platform}")
actual = hashlib.sha256(Path(tarball).read_bytes()).hexdigest()
if actual != pinned:
    raise SystemExit(f"{asset} sha256 {actual} != pin {pinned}")

notices = []
with tarfile.open(tarball) as tar:
    for member in tar.getmembers():
        if not member.isfile():
            continue
        name = member.name.lstrip("./")
        if name == "third-party-licenses/manifest.json" or (
            name.startswith("third-party-licenses/") and "/._" not in name and not name.split("/")[-1].startswith("._")
        ):
            extracted = tar.extractfile(member)
            if extracted is None:
                continue
            notices.append((name, extracted.read()))
if not any(name.endswith("/LICENSE") or name.endswith("/LICENSE-MIT") for name, _ in notices):
    raise SystemExit(f"{asset} has no third-party-licenses texts")
manifest = next((body for name, body in notices if name.endswith("manifest.json")), None)
if manifest is None:
    raise SystemExit(f"{asset} has no third-party-licenses/manifest.json")

lines = [
    f"Pulse {version}",
    "Copyright (c) GenA",
    "",
    "The pulse binary shipped in Shapoclyack images is GenDec/Pulse, declared MIT",
    "in Cargo.toml (`license = \"MIT\"`). GenDec has no root LICENSE or NOTICE file.",
    "The MIT permission notice is:",
    "",
    "Permission is hereby granted, free of charge, to any person obtaining a copy",
    "of this software and associated documentation files (the \"Software\"), to deal",
    "in the Software without restriction, including without limitation the rights",
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
    "copies of the Software, and to permit persons to whom the Software is",
    "furnished to do so, subject to the following conditions:",
    "",
    "The above copyright notice and this permission notice shall be included in all",
    "copies or substantial portions of the Software.",
    "",
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR",
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE",
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER",
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,",
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE",
    "SOFTWARE.",
    "",
    f"Taken from the pinned tarball {asset} (sha256 {pinned}).",
    "The installer copies only the pulse binary; these notices are what that",
    "tarball ships beside it and what a redistribution must keep.",
    "",
    "Third-party notices from the tarball",
    "------------------------------------",
    "",
]
out = Path(dest)
chunks = ["\n".join(lines).encode()]
for name, body in sorted(notices):
    chunks.append(f"----- {name} -----\n".encode())
    chunks.append(body)
    if not body.endswith(b"\n"):
        chunks.append(b"\n")
    chunks.append(b"\n")
out.write_bytes(b"".join(chunks))
print(f"notice={dest} files={len(notices)} bytes={out.stat().st_size}")
PY

echo "Pulse evidence: ${OUT}"
ls -l "$OUT"
