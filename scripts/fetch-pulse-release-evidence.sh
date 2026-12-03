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
#
# cargo and a checkout-capable git are required for the SBOM. The token needs
# contents:read on onixus/GenDec. Nothing here is a substitute for the pin in
# scripts/pulse-pinned.sha256: checksums.txt is recorded beside it, not trusted
# instead of it.
set -euo pipefail

VERSION="${1:?usage: fetch-pulse-release-evidence.sh vX.Y.Z OUTDIR}"
OUT="${2:?usage: fetch-pulse-release-evidence.sh vX.Y.Z OUTDIR}"
REPO="${PULSE_GITHUB_REPO:-onixus/GenDec}"

case "$VERSION" in
  v[0-9]*) ;;
  *) echo "Pulse version must look like v1.6.0, got ${VERSION}" >&2; exit 2 ;;
esac
command -v gh >/dev/null || { echo "gh is required" >&2; exit 2; }
if [[ -n "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]]; then
  export GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN}}"
elif ! gh auth token >/dev/null 2>&1; then
  echo "GH_TOKEN or GITHUB_TOKEN with contents:read on ${REPO} is required" >&2
  exit 2
fi
command -v git >/dev/null || { echo "git is required" >&2; exit 2; }
command -v cargo >/dev/null || { echo "cargo is required to build the Pulse SBOM" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

echo "==> ${REPO} ${VERSION}: checksums and release notes"
gh release download "$VERSION" --repo "$REPO" --clobber \
  --pattern 'checksums.txt' \
  --pattern 'checksums.txt.cosign.bundle' \
  --dir "$OUT"
test -s "${OUT}/checksums.txt"
test -s "${OUT}/checksums.txt.cosign.bundle"
gh release view "$VERSION" --repo "$REPO" --json tagName,name,body,publishedAt \
  --jq '{tag:.tagName, name:.name, published:.publishedAt, notes:.body}' \
  > "${OUT}/pulse-release-notes.json"
python3 - "$OUT/pulse-release-notes.json" "$VERSION" <<'PY'
import json, sys
path, version = sys.argv[1:]
doc = json.load(open(path, encoding="utf-8"))
if doc.get("tag") != version:
    raise SystemExit(f"release notes tag is {doc.get('tag')!r}, expected {version}")
if not str(doc.get("notes") or "").strip():
    raise SystemExit("release notes are empty")
print(f"notes={len(doc['notes'])} chars tag={doc['tag']}")
PY

# The pin file is the trust anchor. checksums.txt must agree with it for every
# platform this repository pins at VERSION, or the publish is shipping a
# different byte string than the one review accepted.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

pinned_platform() {  # pinned_platform <version> <platform> <pins>
  awk -v v="$1" -v p="$2" '
    /^[[:space:]]*(#|$)/ { next }
    $1 == v && $2 == p { print $3; exit }
  ' "$3"
}
python3 - "$VERSION" "$OUT/checksums.txt" "$ROOT/scripts/pulse-pinned.sha256" <<'PY'
import sys
version, checksums_path, pins_path = sys.argv[1:]

def pins(path):
    found = {}
    for number, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3 or len(parts[2]) != 64:
            raise SystemExit(f"{path}:{number}: not '<version> <platform> <sha256>'")
        found[(parts[0], parts[1])] = parts[2]
    return found

def checksums(path):
    found = {}
    for number, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line:
            continue
        digest, name = line.split()
        # "digest  dist/pulse-v1.6.0-linux-amd64.tar.gz"
        base = name.rsplit("/", 1)[-1]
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

work="$(mktemp -d "${TMPDIR:-/tmp}/pulse-sbom.XXXXXX")"
trap 'rm -rf "$work"' EXIT
echo "==> SPDX SBOM from ${REPO}@${VERSION} packaging/generate_sbom.sh"
# gh uses GH_TOKEN; the token must not appear in the clone URL.
gh repo clone "$REPO" "$work/src" -- --depth 1 --branch "$VERSION" --quiet
if [[ ! -f "$work/src/packaging/generate_sbom.sh" ]]; then
  echo "packaging/generate_sbom.sh is not in ${REPO}@${VERSION}; refusing to invent an SBOM" >&2
  exit 1
fi
# cargo metadata needs the locked tree. The token is not left in the SBOM.
(
  cd "$work/src"
  bash packaging/generate_sbom.sh
  cp target/pulse-*.spdx.json "$OUT/pulse-${VERSION}.spdx.json"
)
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
gh release download "$VERSION" --repo "$REPO" --clobber \
  --pattern "$notice_asset" --dir "$notice_tmp"
python3 - "$VERSION" "$notice_asset" "$notice_tmp/${notice_asset}" \
  "$ROOT/scripts/pulse-pinned.sha256" "$OUT/pulse-notice.txt" <<'PY'
import hashlib
import sys
import tarfile
from pathlib import Path

version, asset, tarball, pins_path, dest = sys.argv[1:]
platform = asset.removeprefix(f"pulse-{version}-").removesuffix(".tar.gz")
pinned = None
for raw in Path(pins_path).read_text(encoding="utf-8").splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    ver, plat, digest = line.split()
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
