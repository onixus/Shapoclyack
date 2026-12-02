"""Shared CI script behavior and pipeline wiring contracts."""

from __future__ import annotations

import json

import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
JENKINSFILE = (REPO_ROOT / "Jenkinsfile").read_text(encoding="utf-8")
CI_WORKFLOW = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
PR_GATE_WORKFLOW = (REPO_ROOT / ".github/workflows/pr-gate.yml").read_text(encoding="utf-8")


def test_production_probe_smoke_has_bounded_nonroot_writable_temporary_storage():
    invocation = JENKINSFILE.index("python -m pytest -p no:cacheprovider test_naabu_live.py")
    command_start = JENKINSFILE.rfind("docker run ", 0, invocation)
    command = JENKINSFILE[command_start:invocation].split(" -c '", 1)[0]
    argv = shlex.split(command.replace("\\\n", " "))
    mounts = [argv[index + 1] for index, value in enumerate(argv) if value == "--tmpfs"]
    temporary = next((value.split(":", 1)[1] for value in mounts if value.startswith("/tmp:")), None)
    assert temporary is not None, "pytest fixtures must not depend on Docker writable-layer free space"
    options = dict(item.split("=", 1) if "=" in item else (item, True) for item in temporary.split(","))
    assert options.get("rw") and {"nosuid", "nodev", "noexec"} <= options.keys()
    assert options.get("mode") == "1777", "the image's scanner user must be able to create pytest directories"
    size = re.fullmatch(r"([1-9][0-9]*)m", str(options.get("size")))
    assert size and int(size[1]) <= 256, "temporary files must have an explicit small memory bound"
    assert not {"--user", "-u"} & set(argv), "smoke must retain the production image user"


# --- shared CI scripts -----------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["ci-lint.sh", "ci-pytest.sh", "ci-web.sh", "ci-npm-audit.sh", "ci-semgrep.sh", "ci-dast.sh", "ci-jenkins-tests.sh"],
)
def test_the_shared_scripts_are_executable(name: str):
    # Both pipelines invoke them as `scripts/<name>` rather than `bash …`, so
    # a lost mode bit is a broken stage, not a style detail.
    mode = (SCRIPTS / name).stat().st_mode
    assert mode & stat.S_IXUSR, f"scripts/{name} is not executable"


# Directories ruff itself never descends into (build output, caches, vendored
# trees). Everything else is walked, so a `.py` in a new top-level directory
# counts against the lint scope the moment it appears.
_WALK_PRUNE = frozenset(
    {
        "node_modules",
        "__pycache__",
        "venv",
        "dist",
        "build",
        "target",
        "htmlcov",
    }
)


def _python_files_in_tree() -> list[str]:
    """Every .py under the repository root, as forward-slash relative paths."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [
            name for name in dirnames if name not in _WALK_PRUNE and not name.startswith(".")
        ]
        for filename in filenames:
            if filename.endswith(".py"):
                found.append(str(Path(dirpath, filename).relative_to(REPO_ROOT)))
    return sorted(found)


def _ruff_pin() -> str:
    return next(
        line.strip()
        for line in (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("ruff==")
    )


def _run_lint_with_stub_ruff(
    tmp_path: Path, *, version: str | None = None, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run scripts/ci-lint.sh against a stub ``ruff`` that records its argv.

    A stub rather than the real thing: what is under test is the scope and the
    pin check, not whether the tree currently lints.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    argv_file = tmp_path / "argv.txt"
    stub = bindir / "ruff"
    reported = version if version is not None else _ruff_pin().removeprefix("ruff==")
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'if [[ "$1" == "--version" ]]; then echo "ruff {reported}"; exit 0; fi\n'
        f'printf "%s\\n" "$@" > "{argv_file}"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)

    child_env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", **(env or {}))
    result = subprocess.run(
        [str(SCRIPTS / "ci-lint.sh")],
        cwd=REPO_ROOT,
        env=child_env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, argv_file


def test_the_lint_scope_leaves_no_tracked_python_file_out(tmp_path: Path):
    """The scope has to cover every tracked .py, not a package list that ages.

    The list it replaces was `scanner api tests agent`, which missed the seven
    .py files under scripts/ and k8s/scripts/ — including the ones this very
    branch adds to.
    """
    result, argv_file = _run_lint_with_stub_ruff(tmp_path)
    assert result.returncode == 0, result.stderr

    argv = argv_file.read_text(encoding="utf-8").split()
    assert argv[0] == "check"
    targets = [Path(target) for target in argv[1:]]
    assert targets, "ci-lint.sh passed ruff no targets"

    present = _python_files_in_tree()
    # Not `git ls-files`: this test has to run in the same containers the suite
    # runs in, and the one Jenkins uses for the Tests stage has no usable git
    # (the first version of it died there with returncode 255). A check that
    # quietly skips wherever its tooling is missing is the exact defect this
    # branch is about, so it walks the tree itself instead.
    assert any(path.startswith("scripts/") for path in present), (
        "the walk found no scripts/*.py — _WALK_PRUNE is pruning too much"
    )
    uncovered = [
        path
        for path in present
        if not any(target == Path(".") or Path(path).is_relative_to(target) for target in targets)
    ]
    assert not uncovered, f"outside the lint scope {argv[1:]}: {uncovered}"

    assert f"[lint] pinned: {_ruff_pin()}" in result.stdout


def test_the_lint_refuses_a_ruff_that_is_not_the_pin(tmp_path: Path):
    # docs/development.md promises that a local pass means the CI lint passes.
    # It only does while the two versions agree, so the script says so.
    result, _ = _run_lint_with_stub_ruff(tmp_path, version="0.0.0-not-the-pin")
    assert result.returncode == 1
    assert "is not the pinned" in result.stderr
    assert _ruff_pin() in result.stderr, "the message has to name the install command"


def test_the_lint_can_be_told_to_accept_a_different_ruff(tmp_path: Path):
    result, argv_file = _run_lint_with_stub_ruff(
        tmp_path, version="0.0.0-not-the-pin", env={"OCTO_LINT_ALLOW_RUFF_DRIFT": "1"}
    )
    assert result.returncode == 0, result.stderr
    assert "warning" in result.stderr
    assert argv_file.exists(), "the check must still run"


def _run_semgrep_with_stub_docker(
    tmp_path: Path,
    *args: str,
    mount_holds_repo: bool = True,
    report: dict | None = None,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run scripts/ci-semgrep.sh against a stub ``docker`` that logs its argv.

    ``report``, when given, is written where the script reads the JSON back:
    ``<host-root>/<SEMGREP_JSON>``. The stub never creates that file, and a
    missing report is a failed timeout gate, so a passing scan has to plant one.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "docker.log"
    stub = bindir / "docker"
    probe_status = 0 if mount_holds_repo else 1
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        f'if [[ "$*" == *"test -f"* ]]; then exit {probe_status}; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}")
    # The developer's shell must not change the default timeout or report path
    # these tests pin down.
    env.pop("SEMGREP_TIMEOUT", None)
    env.pop("SEMGREP_JSON", None)
    if extra_env:
        env.update(extra_env)
    if report is not None:
        host_root = Path(args[0]) if args else REPO_ROOT
        destination = host_root / env.get("SEMGREP_JSON", "semgrep.json")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report), encoding="utf-8")
    result = subprocess.run(
        [str(SCRIPTS / "ci-semgrep.sh"), *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, calls


def test_the_sast_scan_refuses_a_mount_that_does_not_hold_the_repository(tmp_path: Path):
    """`docker run -v X:/src` is resolved by the host daemon.

    Wrap this stage in `docker { image … }` and X becomes a path inside that
    container, which on the host is some other directory or none. Semgrep only
    catches the "none" half itself; a directory that exists and is not this
    repository it scans happily and exits 0. The probe turns that silent green
    into a red build.
    """
    result, calls = _run_semgrep_with_stub_docker(tmp_path, mount_holds_repo=False)
    assert result.returncode != 0
    assert "requirements-dev.txt" in result.stderr
    assert not any("semgrep scan" in call for call in calls), "scanned despite an empty mount"


def test_the_sast_scan_mounts_the_root_it_is_given(tmp_path: Path):
    host = tmp_path / "workspace"
    host.mkdir()
    result, calls = _run_semgrep_with_stub_docker(
        tmp_path,
        str(host),
        report={"results": [], "errors": []},
    )
    assert result.returncode == 0, result.stderr
    assert calls, "the script ran no docker command"
    assert all(f"-v {host}:/src" in call for call in calls)
    scans = [call for call in calls if "semgrep scan" in call]
    assert len(scans) == 2, "both passes have to run"
    for call in scans:
        assert "--metrics=off" in call
        assert "--timeout 60" in call
        assert "--config p/security-audit" in call
        assert "--config p/secrets" in call
        assert "--config p/python" in call
        assert "semgrep/semgrep:1.177.0@sha256:acaac22ffc7b7cc5926de0751b223bce0b2491c33d18422fa72f632c78d81198" in call
    assert "--no-error" in scans[0]
    assert "--json" in scans[0]
    assert "--output semgrep.json" in scans[0]
    assert "--severity ERROR" in scans[1] and "--error" in scans[1]
    assert "--no-error" not in scans[1]
    assert "--json" not in scans[1]


_PIPELINES = {
    "Jenkinsfile": JENKINSFILE,
    ".github/workflows/ci.yml": CI_WORKFLOW,
    ".github/workflows/pr-gate.yml": PR_GATE_WORKFLOW,
}


@pytest.mark.parametrize("pipeline", sorted(_PIPELINES))
def test_no_pipeline_pins_ruff_of_its_own(pipeline: str):
    # requirements-dev.txt is the single pin; scripts/ci-lint.sh reads it. The
    # drift this replaces was 0.15.22 in the Jenkinsfile against 0.15.20 here.
    text = _PIPELINES[pipeline]
    assert "ruff==" not in text, f"{pipeline} pins Ruff itself"
    assert "ruff check" not in text, f"{pipeline} calls ruff directly, bypassing scripts/ci-lint.sh"


@pytest.mark.parametrize("doc", ["README.md", "README.ru.md", "docs/development.md"])
def test_the_docs_send_developers_to_the_same_lint(doc: str):
    # The README told developers `ruff check .` while docs/development.md told
    # them scripts/ci-lint.sh, which linted four packages — two scopes and one
    # of them narrower than CI's.
    text = (REPO_ROOT / doc).read_text(encoding="utf-8")
    assert "scripts/ci-lint.sh" in text, f"{doc} does not name the lint script"
    assert "ruff check" not in text, f"{doc} spells out a ruff invocation of its own"


@pytest.mark.parametrize("script", ["ci-lint.sh", "ci-pytest.sh", "ci-web.sh", "ci-semgrep.sh", "ci-dast.sh"])
def test_both_pipelines_call_the_same_scripts(script: str):
    assert f"scripts/{script}" in JENKINSFILE + (SCRIPTS / "ci-jenkins-tests.sh").read_text(), f"Jenkinsfile does not call {script}"
    assert f"scripts/{script}" in CI_WORKFLOW, f"ci.yml does not call {script}"


@pytest.mark.parametrize("script", ["ci-lint.sh", "ci-pytest.sh"])
def test_the_pr_gate_calls_the_same_scripts(script: str):
    # The PR gate does not build the console, run Semgrep, or render manifests.
    # The Python half goes through the same scripts, not a pytest line of its own.
    assert f"scripts/{script}" in PR_GATE_WORKFLOW, f"pr-gate.yml does not call {script}"
    assert "python -m pytest" not in PR_GATE_WORKFLOW, "pr-gate.yml calls pytest directly"


def test_npm_audit_uses_the_official_registry_and_fails_closed():
    # One script, called by the PR gate and by the web gate. A mirror, a
    # swallowed exit, or a raised audit level would hide a production advisory.
    text = (SCRIPTS / "ci-npm-audit.sh").read_text(encoding="utf-8")
    assert "https://registry.npmjs.org" in text
    assert "--omit=dev" in text
    assert "|| true" not in text
    assert "audit-level" not in text
    assert "continue-on-error" not in text
    assert "ci-npm-audit.sh" in (SCRIPTS / "ci-web.sh").read_text(encoding="utf-8")
    assert "scripts/ci-npm-audit.sh" in PR_GATE_WORKFLOW
    assert "scripts/ci-npm-audit.sh" in CI_WORKFLOW or "ci-web.sh" in CI_WORKFLOW


def _semgrep_gate(tmp_path: Path, payload: object) -> subprocess.CompletedProcess[str]:
    report = tmp_path / "semgrep.json"
    report.write_text(json.dumps(payload), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "semgrep_timeout_gate.py"), str(report)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_semgrep_timeout_gate_names_the_path_and_rule_without_the_report(tmp_path: Path):
    sentinel = "HUGE_REPORT_BLOB_" + ("x" * 20000)
    result = _semgrep_gate(
        tmp_path,
        {
            "results": [{"extra": {"message": sentinel}}],
            "errors": [
                {
                    "type": "Syntax error",
                    "path": "charts/templates/parse-me.yaml",
                    "message": "yaml parse is expected and must not fail the gate",
                },
                {
                    "code": 2,
                    "level": "warn",
                    "type": "Timeout",
                    "path": "api/db/models.py",
                    "rule_id": "python.lang.security.audit.dangerous-system-call-tainted-env-args",
                    "message": sentinel,
                },
            ],
        },
    )
    assert result.returncode != 0
    assert "api/db/models.py" in result.stderr
    assert "python.lang.security.audit.dangerous-system-call-tainted-env-args" in result.stderr
    assert sentinel not in result.stderr
    assert sentinel not in result.stdout
    assert len(result.stderr) < 2000


def test_semgrep_timeout_gate_passes_a_report_with_only_parse_errors(tmp_path: Path):
    # Semgrep 1.177 writes a data-carrying variant as ["PartialParsing", [spans]].
    # That shape must not raise, and must not fail the build.
    result = _semgrep_gate(
        tmp_path,
        {
            "results": [],
            "errors": [
                {"type": "Syntax error", "path": "vendor/tool.yaml", "message": "bad yaml"},
                {"type": "Other syntax error", "path": "charts/shapoclyack/templates/job.yaml"},
                {"type": {"PartialParsing": []}, "path": "k8s/helm/templates/x.yaml"},
                {
                    "type": [
                        "PartialParsing",
                        [
                            {
                                "path": "web-next/src/components/agent/agent-details-drawer.tsx",
                                "start": {"line": 285, "col": 28, "offset": 0},
                                "end": {"line": 285, "col": 36, "offset": 8},
                            }
                        ],
                    ],
                    "path": "web-next/src/components/agent/agent-details-drawer.tsx",
                    "message": "`& Labels` was unexpected",
                },
            ],
        },
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""


def test_semgrep_timeout_gate_passes_when_there_are_no_errors(tmp_path: Path):
    assert _semgrep_gate(tmp_path, {"results": [], "errors": []}).returncode == 0
    assert _semgrep_gate(tmp_path, {"results": []}).returncode == 0


def test_semgrep_timeout_gate_rejects_a_timeout_encoded_as_a_variant_list(tmp_path: Path):
    result = _semgrep_gate(
        tmp_path,
        {
            "errors": [
                {
                    "type": ["Timeout", []],
                    "path": "api/db/models.py",
                    "rule_id": "python.lang.security.audit.dangerous-system-call-tainted-env-args",
                }
            ]
        },
    )
    assert result.returncode != 0
    assert "api/db/models.py" in result.stderr
    assert "python.lang.security.audit.dangerous-system-call-tainted-env-args" in result.stderr


def test_semgrep_timeout_gate_rejects_an_interfile_timeout(tmp_path: Path):
    result = _semgrep_gate(
        tmp_path,
        {
            "errors": [
                {
                    "type": "TimeoutDuringInterfile",
                    "path": "api/db/models.py",
                    "rule_id": "python.lang.security.audit.dangerous-system-call-tainted-env-args",
                }
            ]
        },
    )
    assert result.returncode != 0
    assert "api/db/models.py" in result.stderr
    assert "python.lang.security.audit.dangerous-system-call-tainted-env-args" in result.stderr


def test_semgrep_timeout_gate_rejects_an_unreadable_report(tmp_path: Path):
    missing = tmp_path / "no-such.json"
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "semgrep_timeout_gate.py"), str(missing)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert str(missing) in result.stderr

    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    broken_result = subprocess.run(
        [sys.executable, str(SCRIPTS / "semgrep_timeout_gate.py"), str(broken)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert broken_result.returncode != 0
    assert str(broken) in broken_result.stderr


def test_the_sast_scan_fails_when_the_report_has_a_timeout(tmp_path: Path):
    """The docker stub exits 0, which is what ``--no-error`` does on a timeout."""
    host = tmp_path / "workspace"
    host.mkdir()
    sentinel = "HUGE_REPORT_BLOB_" + ("y" * 20000)
    result, calls = _run_semgrep_with_stub_docker(
        tmp_path,
        str(host),
        report={
            "results": [{"check_id": "unused", "extra": {"message": sentinel}}],
            "errors": [
                {
                    "type": "Syntax error",
                    "path": "charts/templates/parse-me.yaml",
                    "message": sentinel,
                },
                {
                    "type": "Timeout",
                    "path": "api/db/models.py",
                    "rule_id": "python.lang.security.audit.dangerous-system-call-tainted-env-args",
                    "message": sentinel,
                },
            ],
        },
    )
    assert result.returncode != 0
    assert "api/db/models.py" in result.stderr
    assert "python.lang.security.audit.dangerous-system-call-tainted-env-args" in result.stderr
    assert sentinel not in result.stderr
    assert sentinel not in result.stdout
    assert len(result.stderr) < 4000
    assert sum("semgrep scan" in call for call in calls) == 2, "the ERROR pass still runs"


def test_the_sast_scan_accepts_a_report_whose_only_errors_are_parse_errors(tmp_path: Path):
    host = tmp_path / "workspace"
    host.mkdir()
    result, calls = _run_semgrep_with_stub_docker(
        tmp_path,
        str(host),
        report={
            "errors": [
                {"type": "Syntax error", "path": "vendor/helm/templates/job.yaml", "message": "bad"},
            ]
        },
    )
    assert result.returncode == 0, result.stderr
    assert sum("semgrep scan" in call for call in calls) == 2


def test_the_sast_scan_refuses_an_unlimited_rule_timeout(tmp_path: Path):
    result, calls = _run_semgrep_with_stub_docker(
        tmp_path,
        extra_env={"SEMGREP_TIMEOUT": "0"},
    )
    assert result.returncode != 0
    assert "SEMGREP_TIMEOUT" in result.stderr
    assert not any("semgrep scan" in call for call in calls)


def test_the_sast_scan_honours_a_bounded_timeout_override(tmp_path: Path):
    host = tmp_path / "workspace"
    host.mkdir()
    result, calls = _run_semgrep_with_stub_docker(
        tmp_path,
        str(host),
        report={"errors": []},
        extra_env={"SEMGREP_TIMEOUT": "45"},
    )
    assert result.returncode == 0, result.stderr
    scans = [call for call in calls if "semgrep scan" in call]
    assert len(scans) == 2
    assert all("--timeout 45" in call for call in scans)
    assert "--no-error" in scans[0]
    assert "--severity ERROR" in scans[1] and "--error" in scans[1]


def test_ruff_targets_the_oldest_python_the_matrix_runs():
    # The PR gate runs 3.12 only and leans on Ruff to reject 3.12-only syntax;
    # with no target-version Ruff parses against its newest grammar and does not.
    matrix = re.search(r"for \(PY in \[([^\]]*)\]\)", JENKINSFILE)
    assert matrix, "the Jenkinsfile Python matrix moved; update this test"
    versions = re.findall(r"'3\.(\d+)'", matrix.group(1))
    oldest = min(int(minor) for minor in versions)
    ruff_toml = (REPO_ROOT / "ruff.toml").read_text(encoding="utf-8")
    assert re.search(rf'^target-version = "py3{oldest}"$', ruff_toml, re.MULTILINE), (
        f"ruff.toml must target py3{oldest}, the oldest Python the Jenkinsfile tests"
    )


def test_both_pipelines_validate_the_prometheus_rules():
    # The Kustomize stage ran two scripts in Jenkins and one in the workflow.
    for name, text in (("Jenkinsfile", JENKINSFILE), ("ci.yml", CI_WORKFLOW)):
        assert "validate-prometheus-rules.sh" in text, f"{name} skips the Prometheus rules"


def test_the_pytest_script_declares_the_integration_infrastructure():
    body = (SCRIPTS / "ci-pytest.sh").read_text(encoding="utf-8")
    assert "OCTO_REQUIRE_INTEGRATION" in body
    assert "--cov-fail-under" in body


def test_the_dast_stage_cannot_reach_outside_its_stand():
    """The product scans other networks; a scan of the product must not.

    The containment is the network, not a promise in the scan config: an
    internal network has no default route, and the API is told not to start a
    scan of its own. Either half missing turns the stage into a scanner aimed
    at whatever the agent can route to.
    """
    body = (SCRIPTS / "ci-dast.sh").read_text(encoding="utf-8")
    assert "network create --internal" in body, "the stand must have no default route"
    assert "OCTO_ALLOW_SCAN_START=false" in body, "the stand must not be able to start a scan"
    assert "OCTO_RATE_LIMIT_ENABLED=false" in body, (
        "a 429 mid-scan is a different body, which ZAP scores as SQL injection"
    )
    assert "OCTO_WEB_DIST=/opt/shapoclyack-dast-no-console" in body, (
        "the stand must not mount the console the API image carries"
    )
    # The hook logs in once. Both scan budgets run after that, and the access
    # token is capped by the session end. Idle must be strictly longer or the
    # API refuses to boot.
    assert "ACCESS_MINUTES=$(( DAST_MINUTES * 2 + 5 ))" in body
    assert "IDLE_MINUTES=$(( ACCESS_MINUTES + 5 ))" in body
    assert "SESSION_MINUTES=$(( ACCESS_MINUTES + 5 ))" in body
    assert "OCTO_ACCESS_TOKEN_EXPIRE_MINUTES=${ACCESS_MINUTES}" in body
    assert "OCTO_SESSION_IDLE_MINUTES=${IDLE_MINUTES}" in body
    assert "OCTO_JWT_EXPIRE_MINUTES=${SESSION_MINUTES}" in body
    assert "remove_zap_work" in body, (
        "a root-owned ZAP __pycache__ must not fail the EXIT trap after a clean scan"
    )
    assert 'chmod a+rwx "${ZAP_WRK}"' in body
    assert body.index('chmod a+rwx "${ZAP_WRK}"') < body.index("--entrypoint zap-api-scan.py"), (
        "the scanner work directory must be writable by uid 1000 before ZAP starts"
    )
    assert '-v "${ZAP_WRK}":/zap/wrk:rw' in body
    assert '-v "${REPORT_DIR}":/zap/wrk:rw' not in body, (
        "the checkout must not be the scanner mount"
    )
    assert "zap_pre_shutdown" in body
    assert "/api/auth/me" in body
    for skipped in ("auth/(?:logout", "sessions/revoke-all", "saml/logout"):
        assert skipped in body, skipped
    assert "timeout(time: 245, unit: 'MINUTES')" in JENKINSFILE
    runs = [line for line in body.splitlines() if line.strip().startswith("docker run")]
    assert runs, "the stand starts nothing"
    assert all("-p " not in line and "--publish" not in line for line in runs), (
        "the API listener must not be published"
    )
    assert "-I" not in body.split("zap-api-scan.py", 1)[-1], "-I would let warnings pass the gate"
    for text in (JENKINSFILE, CI_WORKFLOW):
        assert "scripts/ci-dast.sh" in text
    # The image job has already selected the docker-container Buildx driver.
    # A plain docker build leaves the API image out of the daemon the script
    # inspects. The tag passed to the script is the tag that was loaded.
    step = CI_WORKFLOW.split("name: DAST (ZAP)", 1)[1].split("name: Upload ZAP report", 1)[0]
    assert "docker buildx build --load -f Dockerfile.api -t network-scan-cli:ci-api ." in step
    assert 'scripts/ci-dast.sh network-scan-cli:ci-api "gha-${{ github.run_id }}"' in step


def test_the_dast_scan_refuses_an_image_it_would_have_to_pull(tmp_path: Path):
    """A scan of an image pulled by tag tests whatever the registry serves now."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "docker.log"
    stub = bindir / "docker"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        'if [[ "$1" == "image" && "$2" == "inspect" ]]; then exit 1; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}")
    result = subprocess.run(
        [str(SCRIPTS / "ci-dast.sh"), "network-scan-cli:not-built-here", "probe"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "not a local image" in result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[0] == "image inspect network-scan-cli:not-built-here"
    assert not any(call.startswith("run ") for call in calls), calls


@pytest.mark.parametrize("junit_enabled", [False, True])
@pytest.mark.parametrize("failure", ["unraisable", "thread"])
def test_ci_fails_when_passing_assertions_hide_unhandled_errors(tmp_path, failure, junit_enabled):
    """Execute the shared script: checking its text would not prove the gate."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = scripts / "ci-pytest.sh"
    script.write_text((SCRIPTS / script.name).read_text(encoding="utf-8"))
    source = (
        "def test_unraisable():\n"
        "    class Broken:\n"
        "        def __del__(self):\n"
        "            raise RuntimeError('shutdown regression')\n"
        "    obj = Broken()\n"
        "    del obj\n"
        "    assert True\n"
        if failure == "unraisable" else
        "import threading\n"
        "def test_thread():\n"
        "    def broken():\n"
        "        raise RuntimeError('shutdown regression')\n"
        "    thread = threading.Thread(target=broken)\n"
        "    thread.start()\n"
        "    thread.join()\n"
        "    assert True\n"
    )
    (tmp_path / "test_failure.py").write_text(source, encoding="utf-8")
    # Jenkins exports JUNIT_XML / COVERAGE_XML to the cell: inherited here, the
    # script would load tests.ci_timing from a scratch directory without tests/.
    env = {k: v for k, v in os.environ.items() if k not in {"JUNIT_XML", "COVERAGE_XML"}}
    env["OCTO_REQUIRE_INTEGRATION"] = "0"
    if junit_enabled:
        plugins = tmp_path / "tests"
        plugins.mkdir()
        (plugins / "__init__.py").write_text("")
        (plugins / "ci_timing.py").write_text(
            (SCRIPTS.parent / "tests" / "ci_timing.py").read_text(encoding="utf-8")
        )
        env["JUNIT_XML"] = "nested-junit.xml"
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env['PATH']}"
    result = subprocess.run(
        ["bash", str(script), "--no-cov", "test_failure.py"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "shutdown regression" in result.stdout + result.stderr
    assert "1 passed" not in result.stdout
    if junit_enabled:
        assert (tmp_path / "nested-junit.xml").is_file()
        records = [
            json.loads(line)
            for line in (tmp_path / "nested-junit-timings.jsonl").read_text().splitlines()
        ]
        assert any(record.get("outcome") == "failed" for record in records)


# --- GitHub Actions pins ---------------------------------------------------
#
# A tag such as actions/checkout@v4 is a name the publisher can move. The
# release workflow already pins third-party actions to a commit SHA and keeps
# the release in a comment; every other external uses: follows that. A local
# ./.github/actions/... step is this repository, so it stays a path.

_ACTION_GLOBS = ("*.yml", "*.yaml")
_USES_LINE = re.compile(r"^(\s*)(?:-\s*)?uses:\s*(\S+)(?:\s+#\s*(\S.*?))?\s*$")
_PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+@[0-9a-f]{40}$")
_VERSION_COMMENT = re.compile(r"^v\d+(?:\.\d+)*$")


def _action_definition_files() -> list[Path]:
    workflows = REPO_ROOT / ".github" / "workflows"
    actions = REPO_ROOT / ".github" / "actions"
    files: list[Path] = []
    for pattern in _ACTION_GLOBS:
        files.extend(workflows.glob(pattern))
        files.extend(actions.rglob(f"action{pattern[1:]}"))
    return sorted(files)


def _uses_values(node: object) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses":
                if not isinstance(value, str):
                    raise AssertionError(f"uses: is not a string ({value!r})")
                found.append(value)
            else:
                found.extend(_uses_values(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_uses_values(item))
    return found


def _action_pin_problems(text: str) -> list[str]:
    """Mutable external refs, and pinned refs with no release comment."""
    problems: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        match = _USES_LINE.match(line)
        if match is None:
            if re.match(r"^\s*(?:-\s*)?uses:\s*", line):
                problems.append(f"{lineno}: unreadable uses")
            continue
        ref, comment = match.group(2), match.group(3)
        if ref.startswith("./"):
            continue
        if _PINNED_ACTION.fullmatch(ref) is None:
            problems.append(f"{lineno}: mutable action ref {ref}")
            continue
        token = comment.split()[0] if comment else ""
        if _VERSION_COMMENT.fullmatch(token) is None:
            problems.append(f"{lineno}: {ref} needs a version comment (# v1.2.3)")
    return problems


def test_external_actions_are_pinned_to_commits():
    files = _action_definition_files()
    assert files, "expected workflow and composite action files"
    problems: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(REPO_ROOT)
        declared = _uses_values(yaml.safe_load(text))
        lined = [
            match.group(2)
            for line in text.splitlines()
            if not line.lstrip().startswith("#")
            for match in [_USES_LINE.match(line)]
            if match is not None
        ]
        if sorted(declared) != sorted(lined):
            problems.append(f"{relative}: uses: is not a single line")
        problems.extend(f"{relative}:{item}" for item in _action_pin_problems(text))
    assert not problems, "unpinned actions:\n" + "\n".join(problems)


def test_action_pin_rule_rejects_tags_and_allows_local_actions():
    checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
    assert _action_pin_problems("      - uses: actions/checkout@v4\n")
    assert _action_pin_problems("        uses: ./.github/actions/synthetic-load-test\n") == []
    assert _action_pin_problems(f"      - uses: {checkout} # v4.4.0\n") == []
    assert _action_pin_problems(f"      - uses: {checkout}\n")
