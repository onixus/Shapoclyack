"""Supply-chain checks for the Pulse binary the scanner runs.

The Pulse CLI comes from a GenDec GitHub Release and is granted
``cap_net_raw,cap_net_admin`` in the images, so a swapped binary is
root-equivalent on a sensor host. ``scripts/pulse-pinned.sha256`` is what makes
that a reviewed decision instead of a trusted download: these tests drive the
real installer script offline (a fake ``curl`` serves a local release) and
assert that a tarball which does not match the pinned digest is refused, and
that no environment knob turns the check off.

They also fail on the drift this is actually vulnerable to in practice: a
``PULSE_VERSION`` bump in one file and not the others, or a bump with no
matching pin.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "scripts" / "install-pulse.sh"
PINS = REPO_ROOT / "scripts" / "pulse-pinned.sha256"

# Kept in step with the case statement in install-pulse.sh.
_PLATFORMS = {
    ("linux", "x86_64"): "linux-amd64",
    ("linux", "aarch64"): "linux-arm64",
    ("linux", "arm64"): "linux-arm64",
    ("darwin", "arm64"): "darwin-arm64",
    ("darwin", "x86_64"): "darwin-amd64",
}


def _host_platform() -> str:
    key = (platform.system().lower(), platform.machine().lower())
    if key not in _PLATFORMS:
        pytest.skip(f"install-pulse.sh does not support {key}")
    return _PLATFORMS[key]


def _parse_pins(text: str) -> dict[tuple[str, str], str]:
    pins: dict[tuple[str, str], str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        version, plat, digest = line.split()
        pins[(version, plat)] = digest.lower()
    return pins


def _default_arg(path: Path, name: str) -> str:
    """The value of `<name>` in a build file: `ARG <name>=…`,
    `<name>="${<name>:-…}"`, `def <name> = '…'`, or an indented `<name>=v…`
    line of a workflow's `build-args` block."""
    text = path.read_text()
    for pattern in (
        rf"^ARG {name}=(\S+)$",
        rf'^\w+="\$\{{{name}:-(v?[0-9][^}}"]*)\}}"',
        rf"^def {name} = '([^']+)'$",
        rf"^\s+{name}=(v\S+)$",
    ):
        match = re.search(pattern, text, re.MULTILINE)
        if match:
            return match.group(1)
    raise AssertionError(f"no default for {name} in {path}")


# --- version/pin consistency -------------------------------------------------


def test_pinned_version_matches_every_build_file():
    """A PULSE_VERSION bump that misses one file builds a different binary than
    the one reviewed here; the image and the host install then disagree."""
    declared = {
        "scripts/install-pulse.sh": _default_arg(INSTALLER, "PULSE_VERSION"),
        "Dockerfile": _default_arg(REPO_ROOT / "Dockerfile", "PULSE_VERSION"),
        "Dockerfile.allinone": _default_arg(
            REPO_ROOT / "Dockerfile.allinone", "PULSE_VERSION"
        ),
        "Jenkinsfile.publish": _default_arg(
            REPO_ROOT / "Jenkinsfile.publish", "PULSE_VERSION"
        ),
        # Disabled for automatic triggers, but still runnable by hand with
        # push: true, and it hardcodes the version (review round 1, #4).
        ".github/workflows/docker-publish.yml": _default_arg(
            REPO_ROOT / ".github" / "workflows" / "docker-publish.yml", "PULSE_VERSION"
        ),
    }
    assert len(set(declared.values())) == 1, declared


def test_default_version_is_pinned_for_every_supported_platform():
    """The whole point of the pin file: the version that builds by default must
    not fall through to the release's own checksums.txt on any platform."""
    version = _default_arg(REPO_ROOT / "Dockerfile", "PULSE_VERSION")
    pins = _parse_pins(PINS.read_text())
    missing = [
        plat for plat in sorted(set(_PLATFORMS.values())) if (version, plat) not in pins
    ]
    assert not missing, f"{version} has no pinned digest for {missing}"


def test_pins_are_full_sha256_values():
    pins = _parse_pins(PINS.read_text())
    assert pins
    for key, digest in pins.items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest), f"{key} -> {digest!r}"


# --- the installer, driven offline against a fake release --------------------


@pytest.fixture
def fake_release(tmp_path: Path):
    """A local stand-in for a GenDec release plus a `curl` that serves it.

    Returns a callable: run(version, *, pin, skip_checksum, corrupt) -> CompletedProcess.
    """
    if shutil.which("bash") is None:  # pragma: no cover - bash is a hard dep here
        pytest.skip("bash not available")

    asset = _host_platform()
    release = tmp_path / "release"
    release.mkdir()

    payload = tmp_path / "pulse"
    payload.write_text("#!/bin/sh\necho 'pulse 9.9.9'\n")
    payload.chmod(0o755)

    def _tarball(version: str) -> tuple[str, str]:
        name = f"pulse-{version}-{asset}.tar.gz"
        path = release / name
        if not path.exists():
            # Built once and reused: gzip embeds an mtime, so a rebuild would
            # change the digest a previous call in the same test just learned.
            with tarfile.open(path, "w:gz") as tar:
                tar.add(payload, arcname="pulse")
        return name, hashlib.sha256(path.read_bytes()).hexdigest()

    # A `curl` that answers from the release directory and nowhere else, so a
    # test that accidentally reaches the network fails instead of passing.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    curl = bindir / "curl"
    curl.write_text(
        "#!/usr/bin/env bash\n"
        "dest=''; url=''\n"
        "while [[ $# -gt 0 ]]; do\n"
        '  case "$1" in\n'
        '    -o) dest="$2"; shift 2 ;;\n'
        "    -w|-H) shift 2 ;;\n"
        "    -*) shift ;;\n"
        '    *) url="$1"; shift ;;\n'
        "  esac\n"
        "done\n"
        'src="' + str(release) + '/$(basename "$url")"\n'
        'if [[ -f "$src" ]]; then cp "$src" "$dest"; echo 200; else echo 404; fi\n'
    )
    curl.chmod(0o755)

    def run(
        version: str,
        *,
        pins: str | None,
        skip_checksum: bool = False,
        corrupt: bool = False,
        checksums: bool = True,
        image_layout: bool = False,
    ):
        """``image_layout`` installs the way the Dockerfiles' pulse-bin stage
        does -- binary and install record under one prefix that the final
        stage copies to /usr/local -- into ``tmp_path/rootfs``."""
        name, digest = _tarball(version)
        served = digest
        if corrupt:
            # Same name, different bytes: exactly the "release was rewritten
            # after review" case the pin exists to catch. checksums.txt is
            # regenerated from the new bytes, because whoever can rewrite the
            # tarball can rewrite the checksum file sitting next to it.
            path = release / name
            path.write_bytes(path.read_bytes() + b"\x00")
            served = hashlib.sha256(path.read_bytes()).hexdigest()
        if checksums:
            (release / "checksums.txt").write_text(f"{served}  dist/{name}\n")
        prefix = tmp_path / "rootfs" / "usr" / "local" if image_layout else tmp_path / "out"
        dest = prefix / "bin" / "pulse" if image_layout else prefix / "pulse"
        dest.unlink(missing_ok=True)
        pin_file = tmp_path / "pins"
        pin_file.write_text(pins if pins is not None else "")
        env = dict(os.environ)
        env.update(
            PATH=f"{bindir}{os.pathsep}{env['PATH']}",
            PULSE_DEST=str(dest),
            PULSE_VERSION=version,
            PULSE_PINS=str(pin_file),
            PULSE_SKIP_CHECKSUM="1" if skip_checksum else "0",
        )
        env.pop("GITHUB_TOKEN", None)
        env.pop("GH_TOKEN", None)
        env.pop("PULSE_RECORD", None)
        if image_layout:
            env["PULSE_RECORD"] = str(prefix / "share" / "shapoclyack" / "pulse-install.txt")
        proc = subprocess.run(
            ["bash", str(INSTALLER)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return proc, digest, dest

    run.asset = asset  # type: ignore[attr-defined]
    run.release = release  # type: ignore[attr-defined]
    run.rootfs = tmp_path / "rootfs"  # type: ignore[attr-defined]
    run.pins = tmp_path / "pins"  # type: ignore[attr-defined]
    return run


def test_matching_pin_installs(fake_release):
    asset = fake_release.asset
    # Two passes: the tarball's digest is only known once it has been built, so
    # build once to learn it, then again with that value pinned.
    _proc, digest, _dest = fake_release("v9.9.9", pins=None)
    proc, _digest, dest = fake_release("v9.9.9", pins=f"v9.9.9 {asset} {digest}")
    assert proc.returncode == 0, proc.stderr
    assert "verified against pinned digest" in proc.stdout
    assert dest.exists()


def test_pin_mismatch_refuses_to_install(fake_release):
    asset = fake_release.asset
    wrong = "0" * 64
    proc, _digest, dest = fake_release("v9.9.9", pins=f"v9.9.9 {asset} {wrong}")
    assert proc.returncode != 0
    assert "sha256 mismatch" in proc.stderr
    assert "not the bytes this repository was reviewed against" in proc.stderr
    assert not dest.exists()


def test_rewritten_release_is_caught_even_though_checksums_txt_agrees(fake_release):
    """checksums.txt travels with the tarball, so an attacker who can rewrite
    one rewrites both. The pin is the only value they do not control."""
    asset = fake_release.asset
    proc, digest, dest = fake_release("v9.9.9", pins=None)
    assert proc.returncode == 0, proc.stderr  # unpinned: checksums.txt is enough
    proc, _d, dest = fake_release(
        "v9.9.9", pins=f"v9.9.9 {asset} {digest}", corrupt=True
    )
    assert proc.returncode != 0
    assert "sha256 mismatch" in proc.stderr
    assert not dest.exists()


def test_skip_checksum_cannot_bypass_a_pin(fake_release):
    asset = fake_release.asset
    wrong = "0" * 64
    proc, _digest, dest = fake_release(
        "v9.9.9", pins=f"v9.9.9 {asset} {wrong}", skip_checksum=True
    )
    assert proc.returncode != 0
    assert "PULSE_SKIP_CHECKSUM=1 ignored" in proc.stderr
    assert "sha256 mismatch" in proc.stderr
    assert not dest.exists()


def test_unpinned_version_warns_and_falls_back_to_checksums_txt(fake_release):
    asset = fake_release.asset
    proc, _digest, dest = fake_release("v9.9.9", pins=f"v1.0.0 {asset} {'a' * 64}")
    assert proc.returncode == 0, proc.stderr
    assert "is not pinned" in proc.stderr
    assert "sha256 verified: pulse-v9.9.9" in proc.stdout
    assert dest.exists()


def test_unpinned_version_without_checksums_txt_still_refuses(fake_release):
    proc, _digest, dest = fake_release("v9.9.9", pins=None, checksums=False)
    assert proc.returncode != 0
    assert "refusing to install an unverified binary" in proc.stderr
    assert not dest.exists()


# --- the install record: what ties the image's binary back to the pin (#340) --
#
# The image keeps the binary; the pin is a digest of the tarball. The record the
# installer writes in the image layout, and scripts/verify-pulse-image.py reads
# back, is the bridge. These drive both real scripts against each other.

VERIFIER = REPO_ROOT / "scripts" / "verify-pulse-image.py"


def _read_record(rootfs: Path) -> dict[str, str]:
    text = (rootfs / "usr/local/share/shapoclyack/pulse-install.txt").read_text()
    return dict(
        line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#")
    )


def _verify(fake_release, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), "--rootfs", str(fake_release.rootfs),
         "--pins", str(fake_release.pins), *extra],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_the_install_record_ties_the_binary_to_the_pin(fake_release):
    asset = fake_release.asset
    _proc, digest, _dest = fake_release("v9.9.9", pins=None)
    proc, _digest, dest = fake_release(
        "v9.9.9", pins=f"v9.9.9 {asset} {digest}", image_layout=True
    )
    assert proc.returncode == 0, proc.stderr
    # `COPY scripts /app/scripts` puts the build's own pins next to the record.
    image_pins = fake_release.rootfs / "app" / "scripts" / "pulse-pinned.sha256"
    image_pins.parent.mkdir(parents=True)
    image_pins.write_text(fake_release.pins.read_text())
    record = _read_record(fake_release.rootfs)
    assert record == {
        "version": "v9.9.9",
        "platform": asset,
        "verified": "pin",
        "tarball": f"pulse-v9.9.9-{asset}.tar.gz",
        "tarball_sha256": digest,
        "binary_sha256": hashlib.sha256(dest.read_bytes()).hexdigest(),
    }

    verified = _verify(fake_release)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    tarball = fake_release.release / f"pulse-v9.9.9-{asset}.tar.gz"
    both = _verify(fake_release, "--tarball", str(tarball))
    assert both.returncode == 0, both.stdout + both.stderr
    assert "install record and pinned tarball" in both.stdout

    # The binary is swapped after the install -- a later layer, a patched image.
    dest.write_bytes(dest.read_bytes() + b"# not what was installed\n")
    tampered = _verify(fake_release)
    assert tampered.returncode == 1
    assert "changed after the install" in tampered.stdout


@pytest.mark.parametrize(
    ("skip_checksum", "verified"), [(False, "checksums"), (True, "none")]
)
def test_the_install_record_says_when_the_release_was_not_pinned(
    fake_release, skip_checksum, verified
):
    proc, digest, _dest = fake_release(
        "v9.9.9", pins=None, skip_checksum=skip_checksum, image_layout=True
    )
    assert proc.returncode == 0, proc.stderr
    record = _read_record(fake_release.rootfs)
    assert record["verified"] == verified
    # What was actually installed, even though nothing pinned it: that is the
    # digest a reviewer needs in order to pin it, or to reject it.
    assert record["tarball_sha256"] == digest
    result = _verify(fake_release)
    assert result.returncode == 1
    assert f"verified={verified}" in result.stdout


def test_a_host_install_writes_no_record_unless_asked(fake_release, tmp_path):
    asset = fake_release.asset
    _proc, digest, _dest = fake_release("v9.9.9", pins=None)
    proc, _digest, dest = fake_release("v9.9.9", pins=f"v9.9.9 {asset} {digest}")
    assert proc.returncode == 0, proc.stderr
    assert dest.exists()
    assert not list(tmp_path.rglob("pulse-install.txt"))


# --- the pin helper: where the signature actually gates something ------------
#
# install-pulse.sh does not check a signature, on purpose: on the pinned path
# the digest committed here is strictly stronger than anything fetched from the
# release being installed. The signature's job is to gate the moment a *new*
# digest enters this repository, which is scripts/pulse-pin.sh.

PIN_HELPER = REPO_ROOT / "scripts" / "pulse-pin.sh"


@pytest.fixture
def fake_pin_release(tmp_path: Path):
    """A release served to scripts/pulse-pin.sh, with or without a signature."""
    release = tmp_path / "release"
    release.mkdir()

    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "curl").write_text(
        "#!/usr/bin/env bash\n"
        "dest=''; url=''\n"
        "while [[ $# -gt 0 ]]; do\n"
        '  case "$1" in\n'
        '    -o) dest="$2"; shift 2 ;;\n'
        "    -w|-H) shift 2 ;;\n"
        "    -*) shift ;;\n"
        '    *) url="$1"; shift ;;\n'
        "  esac\n"
        "done\n"
        'src="' + str(release) + '/$(basename "$url")"\n'
        'if [[ -f "$src" ]]; then cp "$src" "$dest"; echo 200; else echo 404; fi\n'
    )
    (bindir / "curl").chmod(0o755)

    def run(
        *,
        signed: bool,
        allow_unsigned: bool = False,
        cosign_ok: bool = True,
        version: str = "v9.9.9",
    ):
        lines = [
            f"{'a' * 64}  dist/pulse-{version}-{plat}.tar.gz"
            for plat in ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64")
        ]
        (release / "checksums.txt").write_text("\n".join(lines) + "\n")
        bundle = release / "checksums.txt.cosign.bundle"
        if signed:
            bundle.write_text("{}\n")
        else:
            bundle.unlink(missing_ok=True)
        # A cosign that records that it was called, and with which identity.
        called = tmp_path / "cosign-args"
        called.unlink(missing_ok=True)
        (bindir / "cosign").write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$@" > '
            + str(called)
            + "\n"
            + (
                "exit 0\n"
                if cosign_ok
                else 'echo "signature not verified" >&2\nexit 1\n'
            )
        )
        (bindir / "cosign").chmod(0o755)

        env = dict(os.environ)
        env.update(
            PATH=f"{bindir}{os.pathsep}{env['PATH']}",
            PULSE_PIN_ALLOW_UNSIGNED="1" if allow_unsigned else "0",
        )
        env.pop("GITHUB_TOKEN", None)
        env.pop("GH_TOKEN", None)
        proc = subprocess.run(
            ["bash", str(PIN_HELPER), version],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        args = called.read_text().splitlines() if called.exists() else []
        return proc, args

    return run


def test_pin_helper_refuses_an_unsigned_release(fake_pin_release):
    proc, cosign_args = fake_pin_release(signed=False)
    assert proc.returncode != 0
    assert "nothing to verify" in proc.stderr
    assert proc.stdout == ""
    assert cosign_args == []


def test_pin_helper_allows_an_unsigned_release_only_on_request(fake_pin_release):
    proc, _ = fake_pin_release(signed=False, allow_unsigned=True)
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr
    assert "only as good as this download" in proc.stderr


def test_pin_helper_constrains_the_signer_identity(fake_pin_release):
    """cosign verify-blob with no --certificate-identity accepts a signature
    from anybody, which would make the whole exercise decorative."""
    proc, cosign_args = fake_pin_release(signed=True)
    assert proc.returncode == 0, proc.stderr
    assert "verify-blob" in cosign_args
    identity = cosign_args[cosign_args.index("--certificate-identity") + 1]
    assert identity == (
        "https://github.com/onixus/GenDec/.github/workflows/release.yml"
        "@refs/tags/v9.9.9"
    ), "identity must pin the workflow and the tag, not just the repository"
    issuer = cosign_args[cosign_args.index("--certificate-oidc-issuer") + 1]
    assert issuer == "https://token.actions.githubusercontent.com"


def test_pin_helper_prints_nothing_when_the_signature_fails(fake_pin_release):
    proc, _ = fake_pin_release(signed=True, cosign_ok=False)
    assert proc.returncode != 0
    assert proc.stdout == ""


def test_pin_helper_output_is_parsed_by_the_pin_reader(fake_pin_release):
    """The helper's stdout is pasted into pulse-pinned.sha256 verbatim, so the
    two formats have to stay the same one."""
    proc, _ = fake_pin_release(signed=True)
    assert proc.returncode == 0, proc.stderr
    pins = _parse_pins(proc.stdout)
    assert set(pins) == {("v9.9.9", plat) for plat in set(_PLATFORMS.values())}
    assert set(pins.values()) == {"a" * 64}


# --- "a release ships the latest Pulse" guard --------------------------------
# scripts/check-pulse-latest.sh asks GitHub which GenDec release is the latest
# and fails when the pin is behind; Jenkinsfile.publish runs it before Build &
# push. The script is driven offline with a fake `curl`.

LATEST_GUARD = REPO_ROOT / "scripts" / "check-pulse-latest.sh"


def _run_latest_guard(tmp_path: Path, version: str, *, status: str, body: str):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "curl").write_text(
        "#!/usr/bin/env bash\n"
        "dest=''\n"
        "while [[ $# -gt 0 ]]; do\n"
        '  case "$1" in\n'
        '    -o) dest="$2"; shift 2 ;;\n'
        "    -w|-H) shift 2 ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        f"printf '%s' '{body}' > \"$dest\"\n"
        f"echo {status}\n"
    )
    (bindir / "curl").chmod(0o755)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "GH_TOKEN": "x"}
    return subprocess.run(
        ["bash", str(LATEST_GUARD), version],
        env=env, capture_output=True, text=True, check=False,
    )


def test_latest_guard_passes_on_the_latest_release(tmp_path):
    proc = _run_latest_guard(tmp_path, "v9.9.9", status="200", body='{"tag_name": "v9.9.9"}')
    assert proc.returncode == 0, proc.stderr


def test_latest_guard_fails_on_an_outdated_pin_and_says_how_to_bump(tmp_path):
    proc = _run_latest_guard(tmp_path, "v9.9.8", status="200", body='{"tag_name": "v9.9.9"}')
    assert proc.returncode == 1
    assert "latest: v9.9.9" in proc.stderr
    assert "scripts/pulse-pin.sh v9.9.9" in proc.stderr


def test_latest_guard_does_not_pass_when_github_cannot_be_asked(tmp_path):
    """Unknown is not up to date: a 404/401 (private repo, bad token) must fail
    with its own exit code rather than let a release through."""
    proc = _run_latest_guard(tmp_path, "v9.9.9", status="404", body="{}")
    assert proc.returncode == 3
    assert "HTTP 404" in proc.stderr


def test_publish_pipeline_runs_the_latest_guard_before_building():
    text = (REPO_ROOT / "Jenkinsfile.publish").read_text()
    stage = text.index("stage('Pulse is latest')")
    build = text.index("stage('Build & push')")
    assert stage < build
    block = text[stage:build]
    assert ".release-tooling/scripts/check-pulse-latest.sh '${PULSE_VERSION}'" in block
    # The read-only GenDec credential the build already uses; nothing new.
    assert "GENDEC_READ_TOKEN" in block
    # A real publish errors out; DRY_RUN only marks the build unstable.
    assert "unstable(" in block and "error(" in block
    assert block.index("params.DRY_RUN") < block.index("error(")
    assert "|| true" not in block and "catchError(" not in block


def test_publish_pipeline_archives_pulse_evidence_before_building():
    """A publish must hand the customer checksums, notes and an SBOM (#340)."""
    text = (REPO_ROOT / "Jenkinsfile.publish").read_text()
    evidence = text.index("stage('Pulse evidence')")
    build = text.index("stage('Build & push')")
    assert evidence < build
    block = text[evidence:build]
    assert ".release-tooling/scripts/fetch-pulse-release-evidence.sh '${PULSE_VERSION}'" in block
    assert "GENDEC_READ_TOKEN" in block
    assert 'TMPDIR="\\$WORKSPACE/.publish"' in block
    assert "archiveArtifacts artifacts: 'dist/pulse-evidence/*'" in block
    script = (REPO_ROOT / "scripts" / "fetch-pulse-release-evidence.sh").read_text()
    assert "pulse-notice.txt" in script
    assert "third-party-licenses" in script
    assert "pulse-release-lib.sh" in script
    assert "command -v gh" not in script
    assert "rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e" in script
    # The tag's generator writes target/pulse-<crate>.spdx.json from cwd and
    # ignores CARGO_TARGET_DIR. A read-only mount, or metadata left in the
    # container's /tmp, makes the cp below fail on every publish.
    assert '-v "$work/src:/src:ro"' not in script
    assert "CARGO_TARGET_DIR=/tmp/target" not in script
    assert "CARGO_TARGET_DIR=/src/target" in script
    assert 'cat "$work/src/target/metadata.json"' in script
    assert "params.DRY_RUN" not in block


def test_sbom_without_cargo_lands_where_the_script_copies_it(tmp_path, monkeypatch):
    """The no-cargo path must leave the SPDX file in the clone's target/.

    packaging/generate_sbom.sh writes there relative to cwd and ignores
    CARGO_TARGET_DIR. Metadata left in the container, or a read-only mount of
    the clone, makes the cp fail and the publish stage red, including DRY_RUN.
    """
    work = tmp_path / "work"
    src = work / "src"
    (src / "packaging").mkdir(parents=True)
    (src / "packaging" / "generate_sbom.sh").write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "mkdir -p target\n"
        "cargo metadata --locked --format-version 1 > target/metadata.seen\n"
        "printf '%s\\n' '{\"spdxVersion\":\"SPDX-2.3\"}' > target/pulse-1.6.0.spdx.json\n",
        encoding="utf-8",
    )
    script = (REPO_ROOT / "scripts" / "fetch-pulse-release-evidence.sh").read_text()
    start = script.index("build_sbom_without_cargo() {")
    body = script[start:script.index("if command -v cargo >/dev/null 2>&1; then")]
    driver = tmp_path / "driver.sh"
    driver.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        # The controller has no cargo. Stand in for the rust image: write the\n"
        # metadata where the cargo stub reads it, and refuse anything else.\n"
        "docker() {\n"
        '  [ "$1" = run ] || { echo "unexpected docker $1" >&2; exit 9; }\n'
        "  mount= target_dir=\n"
        "  while [ $# -gt 0 ]; do\n"
        '    case "$1" in\n'
        '      -v) mount="$2"; shift 2 ;;\n'
        "      -e) case \"$2\" in CARGO_TARGET_DIR=*) target_dir=\"${2#*=}\" ;; esac; shift 2 ;;\n"
        "      *) shift ;;\n"
        "    esac\n"
        "  done\n"
        '  [ "$mount" = "$work/src:/src" ] || { echo "clone mounted as $mount, want read-write /src" >&2; exit 9; }\n'
        '  [ "$target_dir" = /src/target ] || '
        '{ echo "CARGO_TARGET_DIR=$target_dir, want /src/target" >&2; exit 9; }\n'
        '  printf \'%s\\n\' \'{"spdxVersion":"SPDX-2.3"}\' > "$work/src/target/metadata.json"\n'
        "}\n"
        f"work={work}\n"
        "RUST_IMAGE=rust:test\n"
        + body +
        "build_sbom_without_cargo\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    proc = subprocess.run(["bash", str(driver)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    written = (src / "target" / "pulse-1.6.0.spdx.json").read_text(encoding="utf-8")
    assert "SPDX-2.3" in written
    seen = (src / "target" / "metadata.seen").read_text(encoding="utf-8")
    assert "SPDX-2.3" in seen


def test_evidence_checksum_parser_accepts_binary_mode_names(tmp_path):
    """sha256sum -b prefixes the name with '*'; the pin scripts strip it."""
    digest = "a" * 64
    checksums = tmp_path / "checksums.txt"
    checksums.write_text(f"{digest}  *dist/pulse-v9.9.9-linux-amd64.tar.gz\n", encoding="utf-8")
    pins = tmp_path / "pins"
    pins.write_text(f"v9.9.9 linux-amd64 {digest}\n", encoding="utf-8")
    proc = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "fetch-pulse-release-evidence.sh"),
         "--verify-checksums", "v9.9.9", str(checksums), str(pins)],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "linux-amd64" not in proc.stderr
