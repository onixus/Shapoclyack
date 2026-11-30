"""Installation safety and lifecycle checks without a Docker daemon."""
import argparse
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess

import pytest

spec = importlib.util.spec_from_file_location(
    "server_installer", Path(__file__).resolve().parents[1] / "scripts/install-server.py"
)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


def test_prepare_production_and_preserve_secrets(tmp_path):
    args = argparse.Namespace(image=installer.DEFAULT_IMAGE, url="https://scan.example.com", port=8080)
    installer.prepare(tmp_path, args)
    path = tmp_path / "compose.json"
    before = path.read_bytes()
    config = json.loads(before)
    api = config["services"]["api"]
    assert api["environment"]["OCTO_ENV"] == "prod"
    assert api["ports"] == ["127.0.0.1:8080:8080"]
    assert "@sha256:" in api["image"]
    assert all("build" not in service for service in config["services"].values())
    assert "ports" not in config["services"]["postgres"]
    assert path.stat().st_mode & 0o777 == 0o600
    credentials = json.loads((tmp_path / "access.json").read_text())
    assert len(credentials["password"]) >= 24
    assert json.loads(api["environment"]["OCTO_API_USERS"])[0]["password"] == credentials["password"]
    for name in ("0", "1", "2", "3", "4"):
        (tmp_path / name).write_text("x")
    with pytest.raises(ValueError, match="not empty") as caught:
        installer.prepare(tmp_path, args)
    message = str(caught.value)
    quoted = shlex.quote(str(tmp_path))
    script = shlex.quote(str(Path(installer.__file__).resolve()))
    compose = shlex.quote(str(tmp_path / "compose.json"))
    assert f"python3 {script} start --directory {quoted}" in message
    assert f"docker compose --project-directory {quoted} -f {compose} down -v" in message
    assert f"rm -rf {quoted}" in message
    assert "does not stop containers" in message
    assert "compose.json: yes" in message
    assert "access.json: yes" in message
    names = message.split("names: ", 1)[1].split(").", 1)[0]
    assert names == "'0', '1', '2', '3', '4', ..."
    assert path.read_bytes() == before


def test_prepare_refuses_unrelated_directory_without_delete(tmp_path):
    directory = tmp_path / "o'brien"
    directory.mkdir()
    (directory / "keep.txt").write_text("stay\n")
    (directory / "a\nb").write_text("x")
    for name in ("m", "c", "d", "e", "f"):
        (directory / name).write_text("x")
    args = argparse.Namespace(image=installer.DEFAULT_IMAGE, url="https://scan.example.com", port=8080)
    with pytest.raises(ValueError, match="not empty") as caught:
        installer.prepare(directory, args)
    message = str(caught.value)
    quoted = shlex.quote(str(directory))
    script = shlex.quote(str(Path(installer.__file__).resolve()))
    assert str(directory) not in message
    assert f"python3 {script} start --directory {quoted}" in message
    assert "rm -rf" not in message
    assert "down -v" not in message
    assert "compose.json: no" in message
    assert "must not be deleted" in message
    first = message.splitlines()[0]
    assert "names: 'a\\nb', 'c', 'd', 'e', 'f', ..." in first
    assert "keep.txt" not in message
    assert (directory / "keep.txt").read_text() == "stay\n"


def test_prepare_enables_screenshots_without_publishing_the_worker(tmp_path, capsys):
    install = tmp_path / "install"
    installer.prepare(install, argparse.Namespace(
        image=installer.DEFAULT_IMAGE,
        url="https://scan.example.com",
        port=8080,
        with_modules=frozenset({"screenshots"}),
        without_modules=frozenset(),
    ))
    config = json.loads((install / "compose.json").read_text())
    worker = config["services"]["screenshot-worker"]
    api = config["services"]["api"]
    assert "@sha256:" in worker["image"]
    assert "ports" not in worker
    assert worker["cap_drop"] == ["ALL"]
    assert "NET_RAW" not in worker
    token = worker["environment"]["OCTO_SCREENSHOT_WORKER_TOKEN"]
    assert len(token) >= 32
    assert token not in capsys.readouterr().out
    assert api["environment"]["SCREENSHOT_WORKER_URL"] == installer.SCREENSHOT_URL
    assert api["environment"]["OCTO_SCREENSHOT_WORKER_TOKEN"] == token
    assert installer.CONFIG_BIND in api["volumes"]
    assert "config:" not in " ".join(config["volumes"])


def test_enable_and_disable_modules_rewrite_compose(tmp_path):
    install = tmp_path / "install"
    installer.prepare(install, argparse.Namespace(
        image=installer.DEFAULT_IMAGE,
        url="https://scan.example.com",
        port=8080,
    ))
    catalogues = tmp_path / "catalogues"
    catalogues.mkdir()
    (catalogues / "bdu-overlay.json").write_text("{}\n")
    (catalogues / "threats-overlay.json").write_text("{}\n")
    installer.rewrite_modules(
        install, enable=frozenset({"bdu", "screenshots"}), disable=frozenset(),
        bdu_host=catalogues.resolve(),
    )
    config = json.loads((install / "compose.json").read_text())
    assert "screenshot-worker" in config["services"]
    assert config["services"]["api"]["environment"]["OCTO_BDU_FSTEC_DATABASE"].endswith("bdu-overlay.json")
    token = config["services"]["screenshot-worker"]["environment"]["OCTO_SCREENSHOT_WORKER_TOKEN"]
    installer.rewrite_modules(
        install, enable=frozenset({"screenshots"}), disable=frozenset(), bdu_host=None,
    )
    again = json.loads((install / "compose.json").read_text())
    assert again["services"]["screenshot-worker"]["environment"]["OCTO_SCREENSHOT_WORKER_TOKEN"] == token
    installer.rewrite_modules(
        install, enable=frozenset(), disable=frozenset({"bdu", "screenshots"}), bdu_host=None,
    )
    off = json.loads((install / "compose.json").read_text())
    assert "screenshot-worker" not in off["services"]
    assert "SCREENSHOT_WORKER_URL" not in off["services"]["api"]["environment"]
    assert "OCTO_BDU_FSTEC_DATABASE" not in off["services"]["api"]["environment"]
    assert installer.CONFIG_BIND not in off["services"]["api"]["volumes"]


def test_reenabling_screenshots_turns_the_copied_stage_back_on(tmp_path, monkeypatch):
    monkeypatch.setattr(installer, "_own_scanner_config", lambda path: None)
    install = tmp_path / "install"
    installer.prepare(install, argparse.Namespace(
        image=installer.DEFAULT_IMAGE,
        url="https://scan.example.com",
        port=8080,
    ))
    target = install / "config" / "default.yaml"
    target.parent.mkdir()
    target.write_text("fingerprint:\n  enabled: false\nscreenshots:\n  enabled: true\n  note: kept\n")
    installer.rewrite_modules(
        install, enable=frozenset(), disable=frozenset({"screenshots"}), bdu_host=None,
    )
    installer.disable_screenshot_stage(install)
    assert "screenshots:\n  enabled: false\n" in target.read_text()
    installer.rewrite_modules(
        install, enable=frozenset({"screenshots"}), disable=frozenset(), bdu_host=None,
    )
    text = target.read_text()
    assert "screenshots:\n  enabled: true\n" in text
    assert "fingerprint:\n  enabled: false\n" in text
    assert "note: kept" in text
    # A later start must not leave the stage off just because the file exists.
    installer.ensure_screenshot_config(install, "unused-image")
    assert "screenshots:\n  enabled: true\n" in target.read_text()


def test_screenshot_flag_patch_touches_only_that_section():
    text = "fingerprint:\n  enabled: false\nscreenshots:\n  enabled: false\n  concurrency: 4\nnuclei:\n  enabled: true\n"
    enabled = installer.patch_screenshot_flag(text, True)
    assert "fingerprint:\n  enabled: false\n" in enabled
    assert "screenshots:\n  enabled: true\n" in enabled
    assert "nuclei:\n  enabled: true\n" in enabled
    assert installer.patch_screenshot_flag(enabled, False) == text


def test_unknown_module_is_rejected():
    with pytest.raises(argparse.ArgumentTypeError, match="unknown module"):
        installer.module_choice("screenshots,nats")


def test_prepare_with_bdu_flag(tmp_path):
    catalogues = tmp_path / "catalogues"
    catalogues.mkdir()
    (catalogues / "bdu-overlay.json").write_text("{}\n")
    (catalogues / "threats-overlay.json").write_text("{}\n")
    install = tmp_path / "install"
    args = argparse.Namespace(
        image=installer.DEFAULT_IMAGE,
        url="https://scan.example.com",
        port=8080,
        bdu=catalogues,
    )
    installer.prepare(install, args)
    config = json.loads((install / "compose.json").read_text())
    api = config["services"]["api"]
    mount = f"{catalogues.resolve()}:{installer.BDU_MOUNT}:ro"
    assert "OCTO_BDU_FSTEC_FETCH_ENABLED" not in api["environment"]
    assert api["environment"]["OCTO_BDU_FSTEC_DATABASE"] == f"{installer.BDU_MOUNT}/bdu-overlay.json"
    assert api["environment"]["OCTO_BDU_THREATS_DATABASE"] == f"{installer.BDU_MOUNT}/threats-overlay.json"
    assert mount in api["volumes"]
    assert "enrichment" not in config["volumes"]
    empty = tmp_path / "empty-bdu"
    empty.mkdir()
    with pytest.raises(ValueError, match="bdu-overlay.json"):
        installer.prepare(tmp_path / "other", argparse.Namespace(
            image=installer.DEFAULT_IMAGE,
            url="https://scan.example.com",
            port=8080,
            bdu=empty,
        ))
    assert not (tmp_path / "other").exists()


@pytest.mark.parametrize("value", ["http://scan.example.com", "https://user:pass@x", "https://x/a",
                                   "https://x?bad=1", "https://x:$PORT", "https://x:99999"])
def test_reject_invalid_public_url(value):
    with pytest.raises(argparse.ArgumentTypeError):
        installer.origin(value)


def test_migration_failure_never_starts_api(tmp_path, monkeypatch):
    calls = []

    def compose(directory, *args, **kwargs):
        calls.append(args)
        if args[0] == "run":
            raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(installer, "compose", compose)
    monkeypatch.setattr(installer, "backup", lambda directory: calls.append(("backup",)))
    with pytest.raises(subprocess.CalledProcessError):
        installer.start(tmp_path, 120)
    assert calls[0] == ("pull",)
    assert calls[2:4] == [("stop", "api"), ("backup",)]
    assert not any(args[0] == "up" and args[-1] == "api" for args in calls)


def test_pull_failure_does_not_stop_running_installation(tmp_path, monkeypatch):
    calls = []

    def compose(directory, *args, **kwargs):
        calls.append(args)
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(installer, "compose", compose)
    with pytest.raises(subprocess.CalledProcessError):
        installer.start(tmp_path, 120)
    assert calls == [("pull",)]


def test_failed_backup_removed(tmp_path, monkeypatch):
    def compose(*args, **kwargs):
        kwargs["stdout"].write(b"partial dump")
        raise subprocess.CalledProcessError(1, ["pg_dump"])

    monkeypatch.setattr(installer, "compose", compose)
    with pytest.raises(subprocess.CalledProcessError):
        installer.backup(tmp_path)
    assert not list((tmp_path / "backups").iterdir())


def test_success_requires_readiness_and_never_builds(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(installer, "compose", lambda directory, *args: calls.append(args))
    monkeypatch.setattr(installer, "backup", lambda directory: calls.append(("backup",)))
    installer.start(tmp_path, 120)
    assert calls[-1] == ("up", "-d", "--no-build", "--wait", "--wait-timeout", "120", "api")
    assert calls[-2] == ("run", "--rm", "--no-deps", "--pull", "never", "api",
                         "python", "-m", "api.db.migrate")
    assert all("build" not in args for args in calls)


def test_inspection_does_not_require_start_flags(tmp_path, monkeypatch):
    (tmp_path / 'compose.json').write_text('{}')
    calls = []
    monkeypatch.setattr(installer.subprocess, 'run', lambda *a, **k: None)
    monkeypatch.setattr(installer, 'compose', lambda directory, *args, **kwargs: calls.append(args))
    installer.preflight(tmp_path)
    assert calls == [('config', '--quiet')]


def test_start_requires_compose_wait_support(tmp_path, monkeypatch):
    (tmp_path / 'compose.json').write_text('{}')
    monkeypatch.setattr(installer.subprocess, 'run', lambda *a, **k: None)
    monkeypatch.setattr(installer, 'compose', lambda *a, **k: subprocess.CompletedProcess([], 0, stdout=''))
    with pytest.raises(ValueError, match='Compose v2'):
        installer.preflight(tmp_path, starting=True)


def test_operation_lock_rejects_concurrent_mutations_and_releases(tmp_path):
    with installer.operation_lock(tmp_path):
        with pytest.raises(ValueError, match='already running'):
            with installer.operation_lock(tmp_path):
                pytest.fail('Concurrent operation acquired the lock')
    with installer.operation_lock(tmp_path):
        pass


def test_private_files_and_backup_ignore_permissive_umask(tmp_path, monkeypatch):
    import os

    monkeypatch.setattr(installer, 'compose', lambda *a, **k: k['stdout'].write(b'dump'))
    previous = os.umask(0)
    try:
        secret = tmp_path / 'secret.json'
        installer.write_private(secret, 'secret')
        backup = installer.backup(tmp_path)
    finally:
        os.umask(previous)
    assert secret.stat().st_mode & 0o777 == 0o600
    assert backup.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        installer.write_private(secret, 'replacement')
    assert secret.read_text() == 'secret'


def test_backup_collision_preserves_existing_dump(tmp_path, monkeypatch):
    timestamp = installer.dt.datetime.now(installer.dt.timezone.utc)

    class FixedClock:
        @staticmethod
        def now(timezone):
            return timestamp

    monkeypatch.setattr(installer.dt, 'datetime', FixedClock)
    monkeypatch.setattr(installer.secrets, 'token_hex', lambda size: 'collision')
    monkeypatch.setattr(installer, 'compose', lambda *a, **k: k['stdout'].write(b'original'))
    original = installer.backup(tmp_path)
    with pytest.raises(FileExistsError):
        installer.backup(tmp_path)
    assert original.read_bytes() == b'original'
