#!/usr/bin/env python3
"""Install the published Shapoclyack appliance; Python standard library only."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import ipaddress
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
# Boxed door (profile B). Not :latest. The release that publishes ONLY=gateway
# writes the digest here in the same change as the tag (INT-5). Empty until
# then: --with-gateway refuses a tag without a digest instead of inventing one.
GATEWAY_IMAGE = ""
# One address, never the compose subnet. API rejects a hostname in these lists.
GATEWAY_SUBNET = "172.31.200.0/24"
GATEWAY_ADDRESS = "172.31.200.10"
GATEWAY_PREFIX = f"{GATEWAY_ADDRESS}/32"
GATEWAY_UID = 101
GATEWAY_GID = 101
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


def require_gateway_image(value: str) -> str:
    """Pinned door image, or a closed failure. Never a floating tag."""
    if not value or not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", value):
        raise ValueError(
            "shapoclyack-gateway has no published digest. Publish ONLY=gateway and "
            "set GATEWAY_IMAGE, or pass --gateway-image as "
            "registry/image:tag@sha256:<64 hex>. A tag without a digest, including "
            ":latest, is refused."
        )
    return value


def subnet_overlaps(left: str, right: str) -> bool:
    return ipaddress.ip_network(left).overlaps(ipaddress.ip_network(right))


def conflicting_subnets(wanted: str, networks: list[dict], own: set[str]) -> list[str]:
    """Names of networks that already hold ``wanted`` or overlap it.

    The installer's own network may keep exactly ``wanted``. A different subnet
    on that network is a lost IPAM address, not a reason to trust a wider range.
    """
    hits: list[str] = []
    for net in networks:
        name = str(net.get("Name") or "")
        configs = (net.get("IPAM") or {}).get("Config") or []
        subnets = [str(item.get("Subnet")) for item in configs if item.get("Subnet")]
        if name in own:
            if subnets and wanted not in subnets and any(subnet_overlaps(wanted, item) for item in subnets):
                hits.append(f"{name} ({', '.join(subnets)})")
            continue
        for subnet in subnets:
            if subnet_overlaps(wanted, subnet):
                hits.append(f"{name} ({subnet})")
    return hits


def _compose_network_names(networks: list[dict], project: str) -> set[str]:
    own = {f"{project}_default", project}
    for net in networks:
        labels = net.get("Labels") or {}
        if labels.get("com.docker.compose.project") == project:
            name = str(net.get("Name") or "")
            if name:
                own.add(name)
    return own


def assert_gateway_subnet_free(config: dict) -> None:
    """Refuse start when the fixed /24 is taken. Never widen the trust list."""
    listed = subprocess.run(
        ["docker", "network", "ls", "-q"], check=True, capture_output=True, text=True,
    )
    ids = [line for line in listed.stdout.split() if line]
    if not ids:
        return
    inspected = subprocess.run(
        ["docker", "network", "inspect", *ids], check=True, capture_output=True, text=True,
    )
    networks = json.loads(inspected.stdout)
    project = str(config.get("name") or "")
    hits = conflicting_subnets(GATEWAY_SUBNET, networks, _compose_network_names(networks, project))
    if not hits:
        return
    raise ValueError(
        f"Compose subnet {GATEWAY_SUBNET} overlaps {', '.join(hits)}. "
        "Free that subnet and start again. The installer does not widen the trusted address."
    )


def _hostname(url: str) -> str:
    host = urlsplit(url).hostname or ""
    if not host:
        raise ValueError(f"{url} has no hostname")
    return host


def _own_gateway_tree(path: Path) -> None:
    """Key mode is not wider than 0640. Owner is the door uid when we may chown.

    A non-root prepare still writes the key. start, which is documented to run
    as root, is what refuses a key the door uid cannot read.
    """
    try:
        for item in (path, *path.rglob("*")):
            os.chown(item, GATEWAY_UID, GATEWAY_GID)
    except PermissionError:
        pass
    os.chmod(path, 0o750)
    key = path / "tls.key"
    if key.is_file():
        os.chmod(key, 0o640)
    cert = path / "tls.crt"
    if cert.is_file():
        os.chmod(cert, 0o644)


def assert_gateway_key_readable(directory: Path) -> None:
    key = directory / "tls" / "tls.key"
    if not key.is_file():
        raise ValueError(f"{key} is missing; the door has no server key")
    if key.stat().st_uid != GATEWAY_UID:
        raise ValueError(
            f"{key} must be owned by uid {GATEWAY_UID}; rerun start as root"
        )


def _copy_private(source: Path, dest: Path, mode: int) -> None:
    data = source.read_bytes()
    if b"PRIVATE KEY" in data and dest.name != "tls.key":
        raise ValueError(f"{source} looks like a private key and is not the server key path")
    descriptor = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    os.chmod(dest, mode)


def install_server_cert(
    directory: Path,
    url: str,
    cert: Path | None,
    key: Path | None,
    *,
    replace: bool,
) -> None:
    """Server certificate for the door. A later start does not mint a new key."""
    if bool(cert) != bool(key):
        raise ValueError("--tls-cert and --tls-key are set together, or neither")
    tls = directory / "tls"
    tls.mkdir(mode=0o750, exist_ok=True)
    dest_crt = tls / "tls.crt"
    dest_key = tls / "tls.key"
    if cert and key:
        if not cert.is_file() or not key.is_file():
            raise ValueError("--tls-cert and --tls-key must be existing files")
        _copy_private(cert, dest_crt, 0o644)
        _copy_private(key, dest_key, 0o640)
        _own_gateway_tree(tls)
        print(f"Server certificate installed from {cert}. The key is not printed.")
        return
    if dest_crt.is_file() and dest_key.is_file():
        _own_gateway_tree(tls)
        return
    if not replace and (dest_crt.is_file() or dest_key.is_file()):
        raise ValueError(f"{tls} has only one of tls.crt and tls.key; refusing to overwrite it")
    issued = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(dest_key), "-out", str(dest_crt),
            "-days", "825", "-subj", f"/CN={_hostname(url)}",
        ],
        check=False, capture_output=True,
    )
    if issued.returncode != 0:
        dest_key.unlink(missing_ok=True)
        dest_crt.unlink(missing_ok=True)
        raise ValueError(
            "could not issue a self-signed certificate (openssl req failed). "
            "Pass --tls-cert and --tls-key. The installer does not use ACME."
        )
    _own_gateway_tree(tls)
    fingerprint = subprocess.run(
        ["openssl", "x509", "-in", str(dest_crt), "-noout", "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True,
    )
    print(
        f"Self-signed certificate for {_hostname(url)}. "
        f"SHA-256 {fingerprint.stdout.strip()}."
    )
    print("The browser will warn. This is a temporary door, not a trusted CA. ACME is not used.")
    print("The key is not printed and is not written to access.json.")


def install_sensor_ca(directory: Path, ca: Path | None, crl: Path | None) -> bool:
    """Copy an operator CA. Never invent one. Returns whether the door should ask."""
    if crl and not ca:
        raise ValueError("--sensor-crl requires --sensor-ca")
    dest = directory / "client-ca"
    if not ca:
        return (dest / "ca.crt").is_file()
    if not ca.is_file():
        raise ValueError(f"--sensor-ca {ca} is not a file")
    if crl and not crl.is_file():
        raise ValueError(f"--sensor-crl {crl} is not a file")
    dest.mkdir(mode=0o755, exist_ok=True)
    _copy_private(ca, dest / "ca.crt", 0o644)
    if crl:
        _copy_private(crl, dest / "ca.crl", 0o644)
    elif (dest / "ca.crl").is_file() and ca:
        # A new CA without a CRL must not keep the previous CA's revocation list.
        (dest / "ca.crl").unlink()
    print("Sensor CA mounted for the door. The door will ask for a certificate and not require one.")
    return True


def gateway_service(image: str, url: str, *, sensor_ca: bool) -> dict:
    volumes = ["./tls:/etc/shapoclyack/tls:ro"]
    if sensor_ca:
        volumes.append("./client-ca:/etc/shapoclyack/client-ca:ro")
    return {
        "image": image,
        "restart": "unless-stopped",
        "user": f"{GATEWAY_UID}:{GATEWAY_GID}",
        "read_only": True,
        "cap_drop": ["ALL"],
        "sysctls": {"net.ipv4.ip_unprivileged_port_start": "0"},
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m"],
        "environment": {"GATEWAY_PUBLIC_ORIGIN": url},
        "ports": ["80:80", "443:443"],
        "volumes": volumes,
        "networks": {"default": {"ipv4_address": GATEWAY_ADDRESS}},
        "depends_on": {"api": {"condition": "service_healthy"}},
        "mem_limit": "256m",
        "cpus": 1.0,
        "logging": _log_options(),
    }


def _remember_loopback_port(api: dict, fallback: int) -> int:
    labels = dict(api.get("labels") or {})
    for item in api.get("ports") or []:
        text = str(item)
        if text.startswith("127.0.0.1:") and text.endswith(":8080"):
            host = text.split(":", 2)[1]
            if host.isdigit():
                fallback = int(host)
                break
    labels["shapoclyack.loopback_port"] = str(fallback)
    api["labels"] = labels
    return fallback


def apply_gateway(config: dict, image: str, url: str, port: int, *, sensor_ca: bool) -> None:
    api = config["services"]["api"]
    _remember_loopback_port(api, port)
    api.pop("ports", None)
    api["environment"]["OCTO_TRUSTED_PROXIES"] = GATEWAY_PREFIX
    api["environment"]["OCTO_AGENT_MTLS_TRUSTED_PROXIES"] = GATEWAY_PREFIX
    labels = dict(api.get("labels") or {})
    if sensor_ca:
        mount = "./client-ca/ca.crt:/var/lib/shapoclyack/client-ca/ca.crt:ro"
        volumes = [item for item in api["volumes"] if "client-ca/ca.crt" not in str(item)]
        volumes.append(mount)
        api["volumes"] = volumes
        api["environment"]["OCTO_AGENT_MTLS_CLIENT_CA"] = "/var/lib/shapoclyack/client-ca/ca.crt"
        labels["shapoclyack.gateway_ca"] = "1"
    else:
        labels.pop("shapoclyack.gateway_ca", None)
    api["labels"] = labels
    config["services"]["gateway"] = gateway_service(image, url, sensor_ca=sensor_ca)
    config["networks"] = {
        "default": {"ipam": {"config": [{"subnet": GATEWAY_SUBNET, "gateway": "172.31.200.1"}]}}
    }


def clear_gateway(config: dict, port: int) -> None:
    """Drop the door and only the trust entries this installer wrote."""
    config["services"].pop("gateway", None)
    config.pop("networks", None)
    api = config["services"]["api"]
    loopback = _remember_loopback_port(api, port)
    api["ports"] = [f"127.0.0.1:{loopback}:8080"]
    env = api["environment"]
    for key in ("OCTO_TRUSTED_PROXIES", "OCTO_AGENT_MTLS_TRUSTED_PROXIES"):
        if env.get(key) == GATEWAY_PREFIX:
            env.pop(key, None)
        elif key in env:
            print(
                f"{key} is not the address this installer wrote ({GATEWAY_PREFIX}); left in place."
            )
    labels = dict(api.get("labels") or {})
    if labels.pop("shapoclyack.gateway_ca", None) == "1":
        env.pop("OCTO_AGENT_MTLS_CLIENT_CA", None)
        api["volumes"] = [
            item for item in api["volumes"] if "client-ca/ca.crt" not in str(item)
        ]
    api["labels"] = labels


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
    if getattr(args, "with_gateway", False):
        require_gateway_image(getattr(args, "gateway_image", "") or GATEWAY_IMAGE)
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
    if getattr(args, "with_gateway", False):
        attach_gateway(directory, config, args, warn=False)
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


def attach_gateway(directory: Path, config: dict, args: argparse.Namespace, *, warn: bool) -> None:
    """Turn the door on in compose. Does not publish the API port."""
    image = require_gateway_image(getattr(args, "gateway_image", "") or GATEWAY_IMAGE)
    url = getattr(args, "url", None) or (
        config["services"].get("gateway", {}).get("environment", {}).get("GATEWAY_PUBLIC_ORIGIN")
    )
    if not url:
        access = directory / "access.json"
        if access.is_file():
            url = json.loads(access.read_text(encoding="utf-8")).get("url")
    if not url:
        raise ValueError("--url is required to enable the door")
    already = "gateway" in config["services"]
    if warn and not already:
        print(
            "Enabling the door. 127.0.0.1:8080 will no longer be published. "
            "The console moves to port 443. Run start to apply this."
        )
    install_server_cert(
        directory, url,
        getattr(args, "tls_cert", None), getattr(args, "tls_key", None),
        replace=True,
    )
    sensor_ca = install_sensor_ca(
        directory, getattr(args, "sensor_ca", None), getattr(args, "sensor_crl", None),
    )
    for key in ("OCTO_TRUSTED_PROXIES", "OCTO_AGENT_MTLS_TRUSTED_PROXIES"):
        previous = config["services"]["api"]["environment"].get(key)
        if previous and previous != GATEWAY_PREFIX:
            print(f"Replacing {key}={previous} with {GATEWAY_PREFIX}.")
    apply_gateway(config, image, url, getattr(args, "port", 8080), sensor_ca=sensor_ca)


def detach_gateway(config: dict, port: int) -> None:
    clear_gateway(config, port)
    print(
        "Door disabled. API publishes 127.0.0.1 again. "
        "Trust entries this installer wrote are removed."
    )


def start(directory: Path, timeout: int) -> None:
    config_path = directory / "compose.json"
    config = load_compose(directory) if config_path.is_file() else None
    door = bool(config and "gateway" in config["services"])
    if door:
        # A taken subnet is an error. Do not fall back to trusting the subnet.
        assert_gateway_subnet_free(config)
        _own_gateway_tree(directory / "tls")
        assert_gateway_key_readable(directory)
        origin = config["services"]["gateway"]["environment"]["GATEWAY_PUBLIC_ORIGIN"]
        install_server_cert(directory, origin, None, None, replace=False)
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
    if door:
        compose(directory, "up", "-d", "--no-build", "--wait", "--wait-timeout", str(timeout), "gateway")
        print("Ready. The door listens on 80 and 443. API port 8080 is not published on the host.")
    else:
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
    parser.add_argument(
        "--with-gateway",
        action="store_true",
        help="Publish 80/443 on the shapoclyack-gateway door and stop publishing API port 8080.",
    )
    parser.add_argument(
        "--without-gateway",
        action="store_true",
        help="Remove the door and publish 127.0.0.1 again. disable only.",
    )
    parser.add_argument(
        "--gateway-image",
        default="",
        help="Pinned door image. Defaults to GATEWAY_IMAGE. A tag without a digest is refused.",
    )
    parser.add_argument("--tls-cert", type=Path, help="Server certificate for the door. With --tls-key.")
    parser.add_argument("--tls-key", type=Path, help="Server private key for the door. Not printed.")
    parser.add_argument("--sensor-ca", type=Path, help="Sensor CA. The door asks for a client certificate and does not require one.")
    parser.add_argument("--sensor-crl", type=Path, help="Optional CRL next to --sensor-ca. Absence does not disable CA checks.")
    args = parser.parse_args(argv)
    if args.with_modules & args.without_modules:
        parser.error("a module cannot be both --with and --without")
    if args.with_gateway and args.without_gateway:
        parser.error("the door cannot be both --with-gateway and --without-gateway")
    if args.command != "disable" and args.without_gateway:
        parser.error("--without-gateway is only valid with disable")
    if args.command not in ("prepare", "install", "enable") and args.with_gateway:
        parser.error("--with-gateway is only valid with prepare, install, or enable")
    if args.command == "enable" and not args.with_modules and not args.with_gateway:
        parser.error("--with or --with-gateway is required for enable")
    if args.command == "disable" and not args.without_modules and not args.without_gateway:
        parser.error("--without or --without-gateway is required for disable")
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
                if args.with_modules or args.without_modules:
                    rewrite_modules(
                        directory,
                        enable=args.with_modules,
                        disable=args.without_modules,
                        bdu_host=bdu_host,
                    )
                if "screenshots" in args.without_modules:
                    disable_screenshot_stage(directory)
                if args.with_gateway or args.without_gateway:
                    config = load_compose(directory)
                    if args.with_gateway:
                        attach_gateway(directory, config, args, warn=True)
                    else:
                        detach_gateway(config, args.port)
                    save_compose(directory, config)
            print("compose.json updated. Run start to recreate containers.")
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
