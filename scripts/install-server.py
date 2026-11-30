#!/usr/bin/env python3
"""Install the published Shapoclyack appliance; Python standard library only."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
from urllib.parse import urlsplit

DEFAULT_IMAGE = (
    "ghcr.io/onixus/shapoclyack-aio:shapoclyack-0.51-1129"
    "@sha256:1e22415232e07fde01753967179166205d6beb978c41f710ac89a1d653d19123"
)
# The database is pinned the same way as the application (#313): a tag alone
# lets the next `compose pull` start a Postgres nobody tested this with. One
# line, so Renovate's regex manager can propose the refresh.
POSTGRES_IMAGE = "postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"
# Optional browser runtime. Not started unless the screenshots module is on.
# Never tagged :latest. Pin together with k8s/shapoclyack/base/screenshot-worker.
SCREENSHOT_WORKER_IMAGE = "ghcr.io/onixus/shapoclyack-screenshot-worker:shapoclyack-0.51-1129@sha256:2870f875d4b72b8872ce2c0e4cfb6f6cb3c0b25d45b796a9af5ac63fa0da50b8"
MODULES = ("bdu", "screenshots")
SCREENSHOT_URL = "http://screenshot-worker:8077"
CONFIG_BIND = "./config/default.yaml:/app/scanner/config/default.yaml:ro"
# The API image runs as uid 1000 (Dockerfile.api: USER octo). A root-owned
# 0600 file on this bind is unreadable inside the container.
API_UID = 1000
API_GID = 1000


def origin(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment
            or not re.fullmatch(r"https://[A-Za-z0-9.:[\]-]+/?", value)):
        raise argparse.ArgumentTypeError("Use an HTTPS origin, e.g. https://scan.example.com")
    try:
        parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return value.rstrip("/")


def image_ref(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", value):
        raise argparse.ArgumentTypeError("Image must be pinned as registry/image:tag@sha256:<64 hex digits>")
    return value


BDU_MOUNT = "/var/lib/shapoclyack/bdu"
BDU_FILES = ("bdu-overlay.json", "threats-overlay.json")


def module_choice(value: str) -> frozenset[str]:
    names: list[str] = []
    for part in value.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in MODULES:
            raise argparse.ArgumentTypeError(
                f"unknown module {name!r}; choose from {', '.join(MODULES)}"
            )
        if name not in names:
            names.append(name)
    if not names:
        raise argparse.ArgumentTypeError(f"name at least one module: {', '.join(MODULES)}")
    return frozenset(names)


def resolve_bdu(path: Path | None) -> Path | None:
    """Absolute host directory that already holds both overlays.

    install does not fetch the catalogues. The compose file bind-mounts this
    directory, so the files remain after the container is recreated.
    """
    if not path:
        return None
    resolved = Path(path).expanduser().resolve()
    missing = [name for name in BDU_FILES if not (resolved / name).is_file()]
    if missing:
        raise ValueError(f"{resolved} must already contain {', '.join(BDU_FILES)}")
    return resolved


def _log_options() -> dict:
    return {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}


def apply_bdu(api: dict, bdu_host: Path) -> None:
    api["environment"]["OCTO_BDU_FSTEC_DATABASE"] = f"{BDU_MOUNT}/bdu-overlay.json"
    api["environment"]["OCTO_BDU_THREATS_DATABASE"] = f"{BDU_MOUNT}/threats-overlay.json"
    mount = f"{bdu_host}:{BDU_MOUNT}:ro"
    volumes = [item for item in api["volumes"] if not str(item).endswith(f":{BDU_MOUNT}:ro")]
    volumes.append(mount)
    api["volumes"] = volumes


def clear_bdu(api: dict) -> None:
    for key in ("OCTO_BDU_FSTEC_DATABASE", "OCTO_BDU_THREATS_DATABASE"):
        api["environment"].pop(key, None)
    api["volumes"] = [
        item for item in api["volumes"] if not str(item).endswith(f":{BDU_MOUNT}:ro")
    ]


def screenshot_service(token: str) -> dict:
    """Browser runtime with no host ports and no raw-socket capabilities."""
    return {
        "image": SCREENSHOT_WORKER_IMAGE,
        "restart": "unless-stopped",
        "user": "1000:1000",
        "read_only": True,
        "cap_drop": ["ALL"],
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=1g"],
        "environment": {
            "SCREENSHOT_WORKER_BIND": "0.0.0.0",
            "SCREENSHOT_WORKER_PORT": "8077",
            "SCREENSHOT_WORKER_NO_SANDBOX": "1",
            "OCTO_SCREENSHOT_WORKER_TOKEN": token,
            "HOME": "/tmp",
            "PLAYWRIGHT_BROWSERS_PATH": "/opt/playwright",
        },
        "healthcheck": {
            "test": ["CMD", "python", "-c",
                     "import urllib.request; urllib.request.urlopen("
                     "'http://127.0.0.1:8077/healthz', timeout=4)"],
            "interval": "15s", "timeout": "5s", "start_period": "30s", "retries": 12,
        },
        "logging": _log_options(),
    }


def patch_screenshot_flag(text: str, enabled: bool) -> str:
    """Flip screenshots.enabled in the image YAML without a YAML parser."""
    marker = "\nscreenshots:\n"
    idx = text.find(marker)
    if idx < 0 and text.startswith("screenshots:\n"):
        idx = 0
        marker = "screenshots:\n"
    if idx < 0:
        raise ValueError("scanner config has no screenshots section")
    head = text[: idx + len(marker)]
    lines = text[idx + len(marker) :].splitlines(keepends=True)
    want = "true" if enabled else "false"
    for index, line in enumerate(lines):
        if line[:1] not in (" ", "\t", "#", "\n") and line.strip():
            break
        if line.strip().startswith("enabled:"):
            indent = line[: len(line) - len(line.lstrip(" "))]
            newline = "\n" if line.endswith("\n") else ""
            lines[index] = f"{indent}enabled: {want}{newline}"
            return head + "".join(lines)
    raise ValueError("scanner config screenshots section has no enabled field")


def apply_screenshots(config: dict, token: str) -> None:
    api = config["services"]["api"]
    api["environment"]["SCREENSHOT_WORKER_URL"] = SCREENSHOT_URL
    api["environment"]["OCTO_SCREENSHOT_WORKER_TOKEN"] = token
    depends = dict(api.get("depends_on") or {})
    depends["screenshot-worker"] = {"condition": "service_healthy"}
    api["depends_on"] = depends
    config["services"]["screenshot-worker"] = screenshot_service(token)


def clear_screenshots(config: dict) -> None:
    config["services"].pop("screenshot-worker", None)
    api = config["services"]["api"]
    for key in ("SCREENSHOT_WORKER_URL", "OCTO_SCREENSHOT_WORKER_TOKEN"):
        api["environment"].pop(key, None)
    depends = dict(api.get("depends_on") or {})
    depends.pop("screenshot-worker", None)
    api["depends_on"] = depends


def manifest(
    image: str,
    url: str,
    port: int,
    password: str,
    *,
    bdu_host: Path | None = None,
    modules: frozenset[str] = frozenset(),
    screenshot_token: str | None = None,
) -> dict:
    db_password = secrets.token_hex(32)
    log = _log_options()
    api_env = {
        "OCTO_ENV": "prod", "OCTO_PUBLIC_BASE_URL": url, "OCTO_API_CORS": url,
        "OCTO_JWT_SECRET": secrets.token_hex(32),
        "OCTO_MASTER_KEY": secrets.token_hex(32),
        "OCTO_API_USERS": json.dumps([
            {"username": "admin", "password": password, "role": "admin"}
        ]),
        "OCTO_POSTGRES_URL": f"postgresql+psycopg://octo:{db_password}@postgres:5432/shapoclyack",
        "OCTO_ALLOW_SCAN_START": "true", "OCTO_JOB_EXECUTION_MODE": "local",
        # Same synchronous result path as the default Kubernetes installation.
        "OCTO_NATS_URL": "", "OCTO_CLICKHOUSE_URL": "",
    }
    # The named config volume is not mounted: an empty volume would hide the
    # image config. Host edits of the scanner config are the screenshots bind
    # only, and only while that module is on.
    volumes = ["output:/app/scanner/output", "state:/app/scanner/state",
               "inputs:/app/scanner/inputs"]
    vol_names = ["postgres", "output", "state", "inputs"]

    config = {
        "services": {
            "postgres": {
                "image": POSTGRES_IMAGE, "restart": "unless-stopped",
                "environment": {"POSTGRES_DB": "shapoclyack", "POSTGRES_USER": "octo",
                                "POSTGRES_PASSWORD": db_password},
                "volumes": ["postgres:/var/lib/postgresql/data"],
                "healthcheck": {"test": ["CMD-SHELL", "pg_isready -U octo -d shapoclyack"],
                                "interval": "5s", "timeout": "5s", "retries": 30},
                "logging": log,
            },
            "api": {
                "image": image, "restart": "unless-stopped", "init": True,
                "ports": [f"127.0.0.1:{port}:8080"],
                "cap_drop": ["ALL"], "cap_add": ["NET_RAW", "NET_ADMIN"],
                "environment": api_env,
                "volumes": volumes,
                "depends_on": {"postgres": {"condition": "service_healthy"}},
                "healthcheck": {
                    "test": ["CMD", "python", "-c",
                             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=4)"],
                    "interval": "10s", "timeout": "5s", "start_period": "60s", "retries": 18,
                },
                "stop_grace_period": "60s", "logging": log,
            },
        },
        "volumes": {name: {} for name in vol_names},
    }
    if bdu_host is not None:
        apply_bdu(config["services"]["api"], bdu_host)
    if "screenshots" in modules:
        apply_screenshots(config, screenshot_token or secrets.token_hex(32))
        volumes = config["services"]["api"]["volumes"]
        if CONFIG_BIND not in volumes:
            volumes.append(CONFIG_BIND)
    return config


def write_private(path: Path, data: str) -> None:
    # Exclusive creation: never overwrite an existing installation's keys.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(data)


def _name_window(preview: list[str], name: str) -> None:
    """Keep the five lexicographically first names, independent of readdir order."""
    if len(preview) < 5:
        preview.append(name)
    elif name < preview[-1]:
        preview[-1] = name
    else:
        return
    preview.sort()


def _occupancy(directory: Path) -> tuple[int, list[str]] | None:
    """Entries already in directory, or None when it is missing or empty."""
    if not directory.exists():
        return None
    preview: list[str] = []
    total = 0
    try:
        for item in directory.iterdir():
            total += 1
            _name_window(preview, item.name)
    except FileNotFoundError:
        if total == 0:
            return None
    if total == 0 or not directory.exists():
        return None
    return total, preview


def _occupied_message(directory: Path, total: int, preview: list[str]) -> str:
    shown = ", ".join(repr(name) for name in preview)
    if total > len(preview):
        shown += ", ..."
    quoted_dir = shlex.quote(str(directory))
    script = shlex.quote(str(Path(__file__).resolve()))
    has_compose = (directory / "compose.json").is_file()
    has_access = (directory / "access.json").is_file()
    lines = [
        (
            f"Installation directory {quoted_dir} already exists and is not empty "
            f"({total} entries; compose.json: {'yes' if has_compose else 'no'}; "
            f"access.json: {'yes' if has_access else 'no'}; names: {shown})."
        ),
        "To start the existing installation, run:",
        f"  python3 {script} start --directory {quoted_dir}",
    ]
    if has_compose:
        compose = shlex.quote(str(directory / "compose.json"))
        lines.extend([
            (
                "Deleting this directory does not stop containers or remove named "
                "volumes. It destroys compose.json (the project name and keys) and "
                "backups stored here, after which start and stop can no longer see "
                "this installation."
            ),
            "A full wipe, only while compose.json still exists, destroys the database:",
            f"  docker compose --project-directory {quoted_dir} -f {compose} down -v",
            "Then remove the directory:",
            f"  rm -rf {quoted_dir}",
        ])
    else:
        lines.append(
            "Choose an empty directory. This path has no compose.json, so it is not "
            "an installation and must not be deleted in order to reinstall."
        )
    return "\n".join(lines)


def selected_modules(args: argparse.Namespace) -> frozenset[str]:
    enabled = set(getattr(args, "with_modules", frozenset()) or ())
    disabled = set(getattr(args, "without_modules", frozenset()) or ())
    overlap = enabled & disabled
    if overlap:
        raise ValueError(
            "module listed in both --with and --without: " + ", ".join(sorted(overlap))
        )
    if getattr(args, "bdu", None):
        if "bdu" in disabled:
            raise ValueError("--without bdu conflicts with --bdu")
        enabled.add("bdu")
    if "bdu" in enabled and not getattr(args, "bdu", None):
        raise ValueError("--with bdu needs --bdu DIR with both overlay files")
    return frozenset(enabled)


def prepare(directory: Path, args: argparse.Namespace) -> None:
    occupied = _occupancy(directory)
    if occupied is not None:
        raise ValueError(_occupied_message(directory, *occupied))
    modules = selected_modules(args)
    bdu_host = resolve_bdu(getattr(args, "bdu", None)) if "bdu" in modules else None
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    password = secrets.token_hex(16)
    config = manifest(
        args.image, args.url, args.port, password,
        bdu_host=bdu_host, modules=modules,
    )
    # Random, persisted project ID prevents volume collisions between installations.
    config["name"] = "shapoclyack-" + secrets.token_hex(6)
    write_private(directory / "compose.json", json.dumps(config, indent=2) + "\n")
    write_private(directory / "access.json", json.dumps(
        {"url": args.url, "username": "admin", "password": password}, indent=2) + "\n")
    print(f"Configuration: {directory / 'compose.json'}")
    print(f"Initial credentials: {directory / 'access.json'} (not printed to logs)")
    if bdu_host is not None:
        print(f"BDU catalogues mounted from {bdu_host}. install does not download them.")
    if "screenshots" in modules:
        print("screenshots module on. Its token is in compose.json and is not printed.")
        print("start copies the scanner config from the image and turns the stage on.")


def compose(directory: Path, *args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "--project-directory", str(directory),
         "-f", str(directory / "compose.json"), *args], check=True, **kwargs,
    )


def preflight(directory: Path, *, starting: bool = False) -> None:
    if not (directory / "compose.json").is_file():
        raise ValueError("No installation found. Run prepare or install first.")
    subprocess.run(["docker", "info"], check=True, stdout=subprocess.DEVNULL)
    compose(directory, "config", "--quiet")
    if not starting:
        return
    for command in ("up", "run"):
        help_text = compose(directory, command, "--help", capture_output=True, text=True).stdout
        required = "--wait" if command == "up" else "--pull"
        if required not in help_text:
            raise ValueError("Docker Compose v2 with up --wait and run --pull is required")


@contextmanager
def operation_lock(directory: Path):
    """Serialize operations that change containers or create a backup."""
    with (directory / ".installer.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("Another installer operation is already running") from exc
        yield


def backup(directory: Path) -> Path:
    backups = directory / "backups"
    backups.mkdir(exist_ok=True, mode=0o700)
    target = backups / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S")
                        + "-" + secrets.token_hex(3) + ".dump")
    # Failed exclusive creation must not remove somebody else's dump.
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            compose(directory, "exec", "-T", "postgres", "pg_dump", "-U", "octo",
                    "-d", "shapoclyack", "-Fc", stdout=stream)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    print(f"PostgreSQL backup: {target}")
    return target


def load_compose(directory: Path) -> dict:
    return json.loads((directory / "compose.json").read_text(encoding="utf-8"))


def save_compose(directory: Path, config: dict) -> None:
    path = directory / "compose.json"
    temporary = directory / ".compose.json.tmp"
    temporary.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def screenshot_token_from(config: dict) -> str | None:
    worker = config["services"].get("screenshot-worker")
    if not worker:
        return None
    token = worker["environment"].get("OCTO_SCREENSHOT_WORKER_TOKEN", "")
    return token or None


def rewrite_modules(
    directory: Path,
    *,
    enable: frozenset[str],
    disable: frozenset[str],
    bdu_host: Path | None,
) -> None:
    if not enable and not disable:
        raise ValueError("name a module with --with or --without")
    config = load_compose(directory)
    api = config["services"]["api"]
    if "bdu" in enable:
        if bdu_host is None:
            raise ValueError("--with bdu needs --bdu DIR with both overlay files")
        apply_bdu(api, bdu_host)
        print(f"bdu enabled from {bdu_host}")
    if "bdu" in disable:
        clear_bdu(api)
        print("bdu disabled; catalogues are not mounted")
    if "screenshots" in enable:
        token = screenshot_token_from(config) or secrets.token_hex(32)
        apply_screenshots(config, token)
        volumes = api["volumes"]
        if CONFIG_BIND not in volumes:
            volumes.append(CONFIG_BIND)
        print("screenshots enabled; token is in compose.json and is not printed")
        # Re-enable must turn the stage back on. start copies the file once and
        # will not overwrite it, so a previous disable would otherwise stick.
        if (directory / "config" / "default.yaml").is_file():
            enable_screenshot_stage(directory)
    if "screenshots" in disable:
        clear_screenshots(config)
        api["volumes"] = [item for item in api["volumes"] if item != CONFIG_BIND]
        print("screenshots disabled; the worker is removed and the stage is turned off")
    save_compose(directory, config)


def _own_scanner_config(path: Path) -> None:
    """Let the API user read the bind. The directory must be traversable."""
    try:
        os.chown(path.parent, API_UID, API_GID)
        os.chown(path, API_UID, API_GID)
    except PermissionError:
        owned = path.parent.stat().st_uid == API_UID and path.stat().st_uid == API_UID
        if not owned:
            raise ValueError(
                f"{path} must be readable by uid {API_UID}; rerun the installer as root"
            ) from None
    os.chmod(path.parent, 0o755)
    os.chmod(path, 0o644)


def enable_screenshot_stage(directory: Path) -> None:
    target = directory / "config" / "default.yaml"
    if not target.is_file():
        return
    target.write_text(
        patch_screenshot_flag(target.read_text(encoding="utf-8"), True),
        encoding="utf-8",
    )
    _own_scanner_config(target)


def ensure_screenshot_config(directory: Path, image: str) -> None:
    """Copy the image scanner config once, then turn the stage on.

    A later start must not overwrite operator edits, but it must still flip
    ``screenshots.enabled`` back to true after ``disable``.
    """
    target = directory / "config" / "default.yaml"
    if target.is_file():
        enable_screenshot_stage(directory)
        return
    target.parent.mkdir(mode=0o755, exist_ok=True)
    created = subprocess.run(
        ["docker", "create", "--pull", "never", image],
        check=True, capture_output=True, text=True,
    )
    container = created.stdout.strip().splitlines()[-1]
    try:
        copied = subprocess.run(
            ["docker", "cp", f"{container}:/app/scanner/config/default.yaml", str(target)],
            check=False, capture_output=True, text=True,
        )
        if copied.returncode != 0:
            raise ValueError(f"could not copy scanner config from {image}: {copied.stderr.strip()}")
    finally:
        subprocess.run(["docker", "rm", container], check=False, stdout=subprocess.DEVNULL)
    patched = patch_screenshot_flag(target.read_text(encoding="utf-8"), True)
    target.write_text(patched, encoding="utf-8")
    _own_scanner_config(target)
    print(f"Scanner config with screenshots enabled: {target}")


def disable_screenshot_stage(directory: Path) -> None:
    target = directory / "config" / "default.yaml"
    if not target.is_file():
        return
    target.write_text(
        patch_screenshot_flag(target.read_text(encoding="utf-8"), False),
        encoding="utf-8",
    )
    _own_scanner_config(target)


def start(directory: Path, timeout: int) -> None:
    config_path = directory / "compose.json"
    config = load_compose(directory) if config_path.is_file() else None
    # Pull failures must leave the existing application running.
    compose(directory, "pull")
    if config and "screenshot-worker" in config["services"]:
        image = config["services"]["api"]["image"]
        ensure_screenshot_config(directory, image)
    compose(directory, "up", "-d", "--no-build", "--wait", "--wait-timeout", str(timeout), "postgres")
    compose(directory, "stop", "api")
    backup(directory)
    # Explicit migration on every start, protected by the application's DB lock.
    # A failure leaves the API stopped and the backup available for recovery.
    compose(directory, "run", "--rm", "--no-deps", "--pull", "never", "api",
            "python", "-m", "api.db.migrate")
    compose(directory, "up", "-d", "--no-build", "--wait", "--wait-timeout", str(timeout), "api")
    print("Ready. Configure your HTTPS reverse proxy to the loopback port in compose.json.")
    print("Sign in using access.json, change the password, and approve the tenant scanning scope.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=["prepare", "install", "start", "status", "logs", "stop", "backup", "enable", "disable"],
    )
    parser.add_argument("--directory", type=Path, default=Path("/opt/shapoclyack"))
    parser.add_argument("--url", type=origin, help="Public HTTPS origin (TLS reverse proxy required)")
    parser.add_argument("--image", type=image_ref, default=DEFAULT_IMAGE)
    parser.add_argument("--port", type=int, default=8080, help="Loopback HTTP port")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument(
        "--bdu",
        type=Path,
        metavar="DIR",
        help=(
            "Host directory that already holds bdu-overlay.json and threats-overlay.json. "
            "Enables the bdu module. Does not download the catalogues or refresh a feed."
        ),
    )
    parser.add_argument(
        "--with",
        dest="with_modules",
        type=module_choice,
        default=frozenset(),
        metavar="MODULE",
        help=f"Enable modules ({', '.join(MODULES)}). Comma-separated. install/prepare/enable.",
    )
    parser.add_argument(
        "--without",
        dest="without_modules",
        type=module_choice,
        default=frozenset(),
        metavar="MODULE",
        help=f"Disable modules ({', '.join(MODULES)}). Comma-separated. disable, or install/prepare.",
    )
    args = parser.parse_args(argv)
    if args.with_modules & args.without_modules:
        parser.error("a module cannot be both --with and --without")
    if args.command == "enable" and not args.with_modules:
        parser.error("--with is required for enable")
    if args.command == "disable" and not args.without_modules:
        parser.error("--without is required for disable")
    if args.command in ("enable", "disable") and (args.with_modules and args.without_modules):
        parser.error("enable takes --with; disable takes --without")
    if args.command in ("prepare", "install") and not args.url:
        parser.error("--url is required for prepare/install")
    if not 1 <= args.port <= 65535 or args.timeout <= 0:
        parser.error("Port must be 1..65535 and timeout must be positive")
    os.umask(0o077)
    directory = args.directory.expanduser().resolve()
    try:
        if args.command in ("prepare", "install"):
            prepare(directory, args)
        if args.command == "prepare":
            return 0
        if args.command in ("enable", "disable"):
            if not (directory / "compose.json").is_file():
                raise ValueError("No installation found. Run prepare or install first.")
            bdu_host = resolve_bdu(args.bdu) if "bdu" in args.with_modules else None
            with operation_lock(directory):
                rewrite_modules(
                    directory,
                    enable=args.with_modules,
                    disable=args.without_modules,
                    bdu_host=bdu_host,
                )
                if "screenshots" in args.without_modules:
                    disable_screenshot_stage(directory)
            print("Modules updated in compose.json. Run start to recreate containers.")
            return 0
        preflight(directory, starting=args.command in ("install", "start"))
        # Read-only inspection remains available during a slow migration/start.
        if args.command == "status":
            compose(directory, "ps")
        elif args.command == "logs":
            compose(directory, "logs", "--tail", "100", "-f")
        else:
            with operation_lock(directory):
                if args.command in ("install", "start"):
                    start(directory, args.timeout)
                elif args.command == "backup":
                    backup(directory)
                elif args.command == "stop":
                    compose(directory, "stop")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Installation failed: {exc}\nConfiguration and data are retained in {directory}. "
              "After fixing the cause, use start; inspect logs for startup errors.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
