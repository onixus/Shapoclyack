"""Screenshot worker request validation. Chromium is never launched."""

from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import socket
import ssl
import threading
import types
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scanner.pipeline.screenshots import REDACT_SCRIPT
from scanner.screenshot_proxy import CaptureProxy, browser_request_allowed, classify_address
from scanner.screenshot_worker import (
    PNG_MAGIC,
    WorkerError,
    WorkerServer,
    _playwright_capture,
    browser_can_launch,
    chromium_args,
    encode_png,
    handle_capture,
    same_navigation_target,
    validate_capture_url,
)

PNG = PNG_MAGIC + b"redacted-bytes"
TOKEN = "test-screenshot-token"


def _body(**overrides: object) -> bytes:
    payload = {
        "url": "https://203.0.113.10/",
        "timeout_seconds": 15,
        "verify_tls": False,
    }
    payload.update(overrides)
    return json.dumps(payload).encode("utf-8")


def _auth_headers(**extra: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"}
    headers.update(extra)
    return headers


def test_redact_script_is_the_stage_script():
    assert "data-shapoclyack-redact" in REDACT_SCRIPT
    assert "querySelectorAll" in REDACT_SCRIPT


@pytest.mark.parametrize(
    "url",
    [
        "ftp://203.0.113.10/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:secret@203.0.113.10/",
        "https://user@203.0.113.10/",
        "http://",
        "",
        "https://203.0.113.10/\n",
    ],
)
def test_rejects_non_http_and_userinfo(url: str):
    with pytest.raises(Exception) as caught:
        validate_capture_url(url)
    assert getattr(caught.value, "error", "") == "invalid_url"


def test_accepts_http_and_https():
    assert (
        validate_capture_url("http://203.0.113.10:8080/login")
        == "http://203.0.113.10:8080/login"
    )
    assert validate_capture_url("https://[2001:db8::1]/") == "https://[2001:db8::1]/"


@pytest.mark.parametrize(
    ("requested", "candidate", "ok"),
    [
        ("http://203.0.113.10/", "http://203.0.113.10/login", True),
        # Scheme may flip only when the numeric port stays the same.
        ("http://203.0.113.10:8443/", "https://203.0.113.10:8443/login", True),
        ("http://203.0.113.10:443/", "https://203.0.113.10/", True),
        ("https://203.0.113.10:80/", "http://203.0.113.10/", True),
        # Default http:80 vs https:443 is a port change → reject.
        ("http://203.0.113.10/", "https://203.0.113.10/login", False),
        ("https://203.0.113.10/", "http://203.0.113.10/", False),
        ("http://203.0.113.10:8080/", "http://203.0.113.10:8080/a", True),
        ("http://203.0.113.10/", "http://169.254.169.254/", False),
        ("http://203.0.113.10/", "http://127.0.0.1/", False),
        ("http://203.0.113.10:8080/", "http://203.0.113.10/", False),
        ("http://203.0.113.10/", "http://203.0.113.10:8443/", False),
        ("http://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443/", True),
        ("http://[2001:db8::1]/", "http://[2001:db8::2]/", False),
    ],
)
def test_same_navigation_target_pins_host_and_port(
    requested: str, candidate: str, ok: bool
):
    assert same_navigation_target(requested, candidate) is ok


def test_off_host_redirect_is_capture_failed(monkeypatch):
    """A 302 that lands off-host must not return pixels (SSRF guard)."""

    class _Request:
        url = "http://169.254.169.254/latest/meta-data/"

        def is_navigation_request(self) -> bool:
            return True

    class _Route:
        def __init__(self) -> None:
            self.request = _Request()
            self.aborted = False
            self.continued = False

        def abort(self) -> None:
            self.aborted = True

        def continue_(self) -> None:
            self.continued = True

    class _Response:
        url = "http://169.254.169.254/latest/meta-data/"

    class _Page:
        url = "http://169.254.169.254/latest/meta-data/"

        def route(self, pattern, handler) -> None:
            route = _Route()
            handler(route)
            assert route.aborted is True
            assert route.continued is False

        def goto(self, url, wait_until, timeout):
            del url, wait_until, timeout
            return _Response()

        def evaluate(self, script):
            del script
            return 0

        def screenshot(self, full_page, type):  # noqa: A002
            del full_page, type
            return PNG

    class _Browser:
        def new_page(self, ignore_https_errors, viewport, proxy=None):
            del ignore_https_errors, viewport, proxy
            return _Page()

        def close(self) -> None:
            return None

    class _Chromium:
        def launch(self, headless, args):
            del headless, args
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake = types.ModuleType("playwright.sync_api")
    fake.sync_playwright = lambda: _Playwright()
    monkeypatch.setitem(__import__("sys").modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(__import__("sys").modules, "playwright.sync_api", fake)

    with pytest.raises(WorkerError) as caught:
        _playwright_capture("http://203.0.113.10/", 5.0, False)
    assert caught.value.error == "capture_failed"

    code, payload = handle_capture(
        _body(url="http://203.0.113.10/"), capture=_playwright_capture
    )
    assert code == 200
    assert payload == {"error": "capture_failed"}


def test_capture_failed_has_no_exception_text():
    def boom(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        del url, timeout, verify_tls
        raise RuntimeError("secret page body and Set-Cookie=session")

    code, payload = handle_capture(_body(), capture=boom)
    assert code == 200
    assert payload == {"error": "capture_failed"}
    rendered = json.dumps(payload)
    assert "secret" not in rendered
    assert "Set-Cookie" not in rendered
    assert "RuntimeError" not in rendered


def test_success_is_standard_base64_png():
    def ok(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        assert url == "https://203.0.113.10/"
        assert timeout == 15
        assert verify_tls is False
        return PNG, 2

    code, payload = handle_capture(_body(), capture=ok)
    assert code == 200
    assert payload["redacted_fields"] == 2
    assert "\n" not in payload["png_base64"]
    assert base64.standard_b64decode(payload["png_base64"]) == PNG


def test_empty_and_non_png_are_capture_failed():
    def empty(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        del url, timeout, verify_tls
        return b"", 0

    def junk(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        del url, timeout, verify_tls
        return b"GIF89a", 1

    assert handle_capture(_body(), capture=empty) == (200, {"error": "capture_failed"})
    assert handle_capture(_body(), capture=junk) == (200, {"error": "capture_failed"})
    with pytest.raises(Exception):
        encode_png(b"not-a-png", 0)


def test_invalid_json_and_types():
    assert handle_capture(b"not-json")[0] == 400
    assert handle_capture(_body(timeout_seconds=0))[0] == 400
    assert handle_capture(_body(timeout_seconds="15"))[0] == 400
    assert handle_capture(_body(verify_tls="false"))[0] == 400
    code, payload = handle_capture(_body(url="https://user@203.0.113.10/"))
    assert code == 400
    assert payload == {"error": "invalid_url"}


def test_http_server_health_and_capture_with_fake_browser(monkeypatch):
    monkeypatch.setenv("OCTO_SCREENSHOT_WORKER_TOKEN", TOKEN)

    def ok(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        del url, timeout, verify_tls
        return PNG, 1

    server = WorkerServer("127.0.0.1", 0, capture=ok, health=lambda: True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.port}"
    try:
        with urlopen(base + "/healthz", timeout=2) as response:
            assert response.status == 200
            assert json.loads(response.read()) == {"status": "ok"}
        request = Request(
            base + "/capture",
            data=_body(),
            headers=_auth_headers(),
            method="POST",
        )
        with urlopen(request, timeout=2) as response:
            payload = json.loads(response.read())
        assert base64.standard_b64decode(payload["png_base64"]) == PNG
        assert payload["redacted_fields"] == 1
        with pytest.raises(HTTPError) as caught:
            urlopen(
                Request(
                    base + "/capture",
                    data=b'{"url":"ftp://x"}',
                    headers=_auth_headers(),
                    method="POST",
                ),
                timeout=2,
            )
        assert caught.value.code == 400
        assert json.loads(caught.value.read()) == {"error": "invalid_url"}
    finally:
        server.shutdown()
        thread.join(timeout=3)


def test_capture_requires_matching_token(monkeypatch):
    monkeypatch.setenv("OCTO_SCREENSHOT_WORKER_TOKEN", TOKEN)

    def ok(url: str, timeout: float, verify_tls: bool) -> tuple[bytes, int]:
        del url, timeout, verify_tls
        return PNG, 0

    server = WorkerServer("127.0.0.1", 0, capture=ok, health=lambda: True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.port}"
    try:
        with pytest.raises(HTTPError) as missing:
            urlopen(
                Request(
                    base + "/capture",
                    data=_body(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                ),
                timeout=2,
            )
        assert missing.value.code == 401
        assert json.loads(missing.value.read()) == {"error": "unauthorized"}

        with pytest.raises(HTTPError) as wrong:
            urlopen(
                Request(
                    base + "/capture",
                    data=_body(),
                    headers=_auth_headers(Authorization="Bearer wrong"),
                    method="POST",
                ),
                timeout=2,
            )
        assert wrong.value.code == 401

        alt = Request(
            base + "/capture",
            data=_body(),
            headers={
                "Content-Type": "application/json",
                "X-Screenshot-Token": TOKEN,
            },
            method="POST",
        )
        with urlopen(alt, timeout=2) as response:
            assert response.status == 200
            assert "png_base64" in json.loads(response.read())
    finally:
        server.shutdown()
        thread.join(timeout=3)


def test_capture_refuses_when_token_unset(monkeypatch):
    monkeypatch.delenv("OCTO_SCREENSHOT_WORKER_TOKEN", raising=False)
    server = WorkerServer(
        "127.0.0.1", 0, capture=lambda *a: (PNG, 0), health=lambda: True
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(HTTPError) as caught:
            urlopen(
                Request(
                    f"http://127.0.0.1:{server.port}/capture",
                    data=_body(),
                    headers=_auth_headers(),
                    method="POST",
                ),
                timeout=2,
            )
        assert caught.value.code == 401
        assert json.loads(caught.value.read()) == {"error": "unauthorized"}
    finally:
        server.shutdown()
        thread.join(timeout=3)


def test_health_checks_chromium_on_disk_without_launching(monkeypatch, tmp_path: Path):
    """A kubelet probe must not start the Playwright driver or a browser."""
    import builtins
    import types as types_mod

    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    real_import = builtins.__import__

    def importable(name, *args, **kwargs):
        if name == "playwright" or name.startswith("playwright."):
            return types_mod.ModuleType(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", importable)
    assert browser_can_launch() is False
    chrome = tmp_path / "chromium" / "chrome"
    chrome.parent.mkdir()
    chrome.write_bytes(b"#!/bin/sh\n")
    chrome.chmod(0o755)
    assert browser_can_launch() is True

    def missing(name, *args, **kwargs):
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    assert browser_can_launch() is False


def test_healthz_unavailable_when_browser_cannot_launch():
    server = WorkerServer("127.0.0.1", 0, health=lambda: False)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(HTTPError) as caught:
            urlopen(f"http://127.0.0.1:{server.port}/healthz", timeout=2)
        assert caught.value.code == 503
        assert json.loads(caught.value.read()) == {"status": "unavailable"}
    finally:
        server.shutdown()
        thread.join(timeout=3)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://127.0.0.2:9/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.1.1/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fe80::abcd]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://0.0.0.0/",
        "http://255.255.255.255/",
        "http://224.0.0.1/",
        "http://[::]/",
        "http://[ff02::1]/",
        "http://[fd00:ec2::254]/",
        "http://100.100.100.200/",
        "http://168.63.129.16/",
        "http://[fec0::1]/",
        "http://printer.local/",
        "http://localhost/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://[64:ff9b:1::808:808]/",
        "http://[2002:7f00:1::]/",
    ],
)
def test_validate_capture_url_rejects_internal_and_bypass_literals(url: str):
    with pytest.raises(WorkerError) as caught:
        validate_capture_url(url)
    assert caught.value.error == "invalid_url"


@pytest.mark.parametrize(
    "url",
    [
        "http://10.1.2.3/",
        "http://10.255.0.1:8080/admin",
        "http://172.16.5.5/",
        "http://192.168.1.20/",
        "http://8.8.8.8/",
        "http://1.1.1.1/cdn.js",
        "https://[64:ff9b::808:808]/",
        "http://scan.example/",
    ],
)
def test_validate_capture_url_allows_rfc1918_public_and_nat64_public(url: str):
    assert validate_capture_url(url) == url


@pytest.mark.parametrize(
    ("candidate", "main", "ok"),
    [
        ("http://203.0.113.10/a.png", False, True),
        ("http://203.0.113.10/app.js", False, True),
        ("http://203.0.113.10/api", False, True),
        ("http://203.0.113.10/frame", False, True),
        ("http://203.0.113.10/app.css", False, True),
        ("http://10.0.0.8/a.png", False, False),
        ("http://192.168.5.5/a.css", False, False),
        ("http://172.16.0.4/x", False, False),
        ("http://127.0.0.1/a.js", False, False),
        ("http://169.254.169.254/latest/meta-data/", False, False),
        ("http://[fe80::1]/a.css", False, False),
        ("http://[::1]/x", False, False),
        ("http://[::ffff:127.0.0.1]/x.js", False, False),
        ("http://1.1.1.1/cdn.js", False, True),
        ("http://8.8.8.8/a.png", False, True),
        ("https://cdn.example/a.css", False, True),
        ("http://printer.local/a.png", False, False),
        ("http://168.63.129.16/", False, False),
        ("http://[fec0::1]/a.png", False, False),
        ("http://169.254.169.254/", True, False),
        ("http://127.0.0.1/", True, False),
        ("http://203.0.113.10/login", True, True),
        ("https://203.0.113.10/", True, False),
    ],
)
def test_browser_request_policy_blocks_cross_host_internal(candidate, main, ok):
    assert (
        browser_request_allowed("http://203.0.113.10/", candidate, main_navigation=main) is ok
    )


def test_classify_address_rejects_azure_imds_and_site_local():
    assert classify_address(ipaddress.ip_address("168.63.129.16")) == "forbidden"
    assert classify_address(ipaddress.ip_address("fec0::1")) == "forbidden"
    assert classify_address(ipaddress.ip_address("100.100.100.200")) == "forbidden"


def test_rfc1918_target_keeps_same_host_subresources_only():
    approved = "http://10.1.2.3:8080/"
    assert browser_request_allowed(
        approved, "http://10.1.2.3:8080/a.png", main_navigation=False
    )
    assert not browser_request_allowed(
        approved, "http://10.1.2.4:8080/a.png", main_navigation=False
    )
    assert not browser_request_allowed(
        approved, "http://169.254.169.254/a.png", main_navigation=False
    )
    assert browser_request_allowed(approved, "http://1.1.1.1/a.png", main_navigation=False)


def _install_fake_browser(monkeypatch, page, launch_args):
    class _Browser:
        def new_page(self, ignore_https_errors, viewport, proxy=None):
            del ignore_https_errors, viewport
            page.seen_proxy = proxy
            return page

        def close(self) -> None:
            page.closed = True

    class _Chromium:
        def launch(self, headless, args):
            del headless
            launch_args.append(args)
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake = types.ModuleType("playwright.sync_api")
    fake.sync_playwright = lambda: _Playwright()
    monkeypatch.setitem(__import__("sys").modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(__import__("sys").modules, "playwright.sync_api", fake)


def test_route_guard_blocks_internal_subresources_and_allows_same_and_public(monkeypatch):
    """img, script, fetch, iframe, and CSS leave the worker only under policy."""
    outcomes: list[str] = []
    specs = [
        {"url": "http://10.0.0.8/a.png", "nav": False},
        {"url": "http://127.0.0.1/a.js", "nav": False},
        {"url": "http://169.254.169.254/latest/meta-data/", "nav": False},
        {"url": "http://[fe80::1]/", "nav": True, "frame": "iframe"},
        {"url": "http://192.168.5.5/a.css", "nav": False},
        {"url": "http://203.0.113.10/ok.png", "nav": False},
        {"url": "http://1.1.1.1/ok.js", "nav": False},
        {"url": "https://cdn.example/app.css", "nav": False},
    ]

    class _Request:
        def __init__(self, spec):
            self.url = spec["url"]
            self.frame = spec.get("frame")
            self._nav = spec["nav"]

        def is_navigation_request(self) -> bool:
            return self._nav

    class _Route:
        def __init__(self, spec):
            self.request = _Request(spec)

        def abort(self) -> None:
            outcomes.append("abort")

        def continue_(self) -> None:
            outcomes.append("continue")

    class _Response:
        url = "http://203.0.113.10/"

    class _Page:
        url = "http://203.0.113.10/"
        main_frame = "main"
        seen_proxy = None
        closed = False

        def route(self, pattern, handler) -> None:
            del pattern
            for spec in specs:
                handler(_Route(spec))

        def goto(self, url, wait_until, timeout):
            del url, wait_until, timeout
            return _Response()

        def evaluate(self, script):
            del script
            return 1

        def screenshot(self, full_page, type):  # noqa: A002
            del full_page, type
            return PNG

    launch_args: list[list[str]] = []
    page = _Page()
    _install_fake_browser(monkeypatch, page, launch_args)
    png, redacted = _playwright_capture("http://203.0.113.10/", 5.0, False)
    assert png == PNG
    assert redacted == 1
    assert outcomes == ["abort"] * 5 + ["continue"] * 3
    assert page.closed is True
    assert page.seen_proxy is not None
    assert page.seen_proxy["server"].startswith("http://127.0.0.1:")
    assert page.seen_proxy.get("bypass") == "<-loopback>"
    assert page.seen_proxy["username"]
    assert page.seen_proxy["password"]
    assert "--disable-quic" in launch_args[0]
    assert "--disable-webrtc" in launch_args[0]
    assert "--no-sandbox" not in launch_args[0]
    port = int(page.seen_proxy["server"].rsplit(":", 1)[1])
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 0.4)


def test_chromium_args_sandbox_flag_follows_config_only(monkeypatch):
    monkeypatch.delenv("SCREENSHOT_WORKER_NO_SANDBOX", raising=False)
    assert "--no-sandbox" not in chromium_args()
    assert "--disable-quic" in chromium_args()
    assert "--proxy-bypass-list=<-loopback>" in chromium_args()
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in chromium_args()
    monkeypatch.setenv("SCREENSHOT_WORKER_NO_SANDBOX", "1")
    assert chromium_args()[-1] == "--no-sandbox"


def test_proxy_startup_failure_is_capture_failed_without_text(monkeypatch):
    def boom(self) -> None:
        raise OSError("secret-upstream-body")

    monkeypatch.setattr("scanner.screenshot_worker.CaptureProxy.start", boom)
    code, payload = handle_capture(_body(), capture=_playwright_capture)
    rendered = json.dumps(payload)
    assert code == 200
    assert payload == {"error": "capture_failed"}
    assert "secret-upstream-body" not in rendered
    assert "OSError" not in rendered


def test_proxy_closes_when_navigation_raises(monkeypatch):
    seen: dict[str, object] = {}

    class _Page:
        url = "http://203.0.113.10/"
        main_frame = "main"

        def route(self, pattern, handler) -> None:
            del pattern, handler

        def goto(self, url, wait_until, timeout):
            del url, wait_until, timeout
            raise RuntimeError("net::ERR_FAILED secret-page")

    class _Browser:
        def new_page(self, ignore_https_errors, viewport, proxy=None):
            del ignore_https_errors, viewport
            seen["proxy"] = proxy
            return _Page()

        def close(self) -> None:
            return None

    class _Chromium:
        def launch(self, headless, args):
            del headless, args
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake = types.ModuleType("playwright.sync_api")
    fake.sync_playwright = lambda: _Playwright()
    monkeypatch.setitem(__import__("sys").modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(__import__("sys").modules, "playwright.sync_api", fake)
    with pytest.raises(WorkerError) as caught:
        _playwright_capture("http://203.0.113.10/", 5.0, False)
    assert caught.value.error == "capture_failed"
    proxy = seen["proxy"]
    assert isinstance(proxy, dict)
    port = int(str(proxy["server"]).rsplit(":", 1)[1])
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 0.4)


def _proxy_auth(proxy: CaptureProxy) -> str:
    token = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    return f"Basic {token}"


def _read_http(sock: socket.socket) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > 65536:
            break
    return bytes(data)


def _exchange(proxy: CaptureProxy, request: bytes, peer_box: dict, response: bytes) -> bytes:
    client = socket.create_connection(("127.0.0.1", proxy.port), 2)
    client.settimeout(2)
    client.sendall(request)
    assert peer_box["event"].wait(2)
    peer: socket.socket = peer_box["sock"]
    peer.settimeout(2)
    upstream = bytearray()
    while b"\r\n\r\n" not in upstream:
        chunk = peer.recv(4096)
        if not chunk:
            break
        upstream.extend(chunk)
    peer_box["upstream"] = bytes(upstream)
    if response:
        peer.sendall(response)
    peer.close()
    payload = bytearray()
    while True:
        chunk = client.recv(4096)
        if not chunk:
            break
        payload.extend(chunk)
    client.close()
    return bytes(payload)


def _connector_factory(box: dict):
    def connector(ip: str, port: int, timeout: float) -> socket.socket:
        del timeout
        left, right = socket.socketpair()
        box["dial"] = (ip, port)
        box["dials"] = box.get("dials", []) + [(ip, port)]
        box["sock"] = right
        box["event"].set()
        return left

    return connector


def test_proxy_pins_public_address_and_preserves_host():
    box: dict = {"event": threading.Event()}
    calls = {"n": 0}

    def resolver(host: str):
        assert host == "public.example"
        calls["n"] += 1
        if calls["n"] == 1:
            return [ipaddress.ip_address("1.1.1.1")]
        return [ipaddress.ip_address("169.254.169.254")]

    with CaptureProxy(
        "http://public.example/",
        timeout=2,
        resolver=resolver,
        connector=_connector_factory(box),
        worker_token="worker-bearer-secret",
    ) as proxy:
        assert proxy.playwright_proxy()["server"].startswith("http://127.0.0.1:")
        assert proxy.playwright_proxy()["bypass"] == "<-loopback>"
        request = (
            "GET http://public.example/path HTTP/1.1\r\n"
            "Host: public.example\r\n"
            f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
            "Authorization: Bearer worker-bearer-secret\r\n"
            "\r\n"
        ).encode()
        client_body = _exchange(
            proxy,
            request,
            box,
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        )
        upstream = box["upstream"]
        assert box["dial"] == ("1.1.1.1", 80)
        assert b"Host: public.example" in upstream
        assert b"Host: 1.1.1.1" not in upstream
        assert b"worker-bearer-secret" not in upstream
        assert proxy.password.encode() not in upstream
        assert b"Proxy-Authorization" not in upstream
        assert b"worker-bearer-secret" not in client_body
        assert proxy.password.encode() not in client_body

        denied = socket.create_connection(("127.0.0.1", proxy.port), 2)
        denied.settimeout(2)
        denied.sendall(
            (
                "GET http://public.example/again HTTP/1.1\r\n"
                "Host: public.example\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode()
        )
        rejection = _read_http(denied)
        denied.close()
        assert rejection.startswith(b"HTTP/1.1 403")
        assert b"169.254.169.254" not in rejection
        assert b"worker-bearer-secret" not in rejection
        assert box["dials"] == [("1.1.1.1", 80)]


def test_proxy_rejects_mixed_public_and_metadata_and_dns_failure():
    def mixed(host: str):
        del host
        return [ipaddress.ip_address("1.1.1.1"), ipaddress.ip_address("169.254.169.254")]

    dials: list[tuple[str, int]] = []

    def connector(ip: str, port: int, timeout: float) -> socket.socket:
        del timeout
        dials.append((ip, port))
        raise AssertionError("must not dial a mixed answer")

    with CaptureProxy(
        "http://public.example/",
        timeout=2,
        resolver=mixed,
        connector=connector,
    ) as proxy:
        sock = socket.create_connection(("127.0.0.1", proxy.port), 2)
        sock.settimeout(2)
        sock.sendall(
            (
                "GET http://public.example/ HTTP/1.1\r\n"
                "Host: public.example\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode()
        )
        body = _read_http(sock)
        sock.close()
        assert body.startswith(b"HTTP/1.1 403")
        assert dials == []

    def broken(host: str):
        del host
        raise OSError("secret-dns-body")

    with CaptureProxy(
        "http://public.example/",
        timeout=2,
        resolver=broken,
        connector=connector,
    ) as proxy:
        sock = socket.create_connection(("127.0.0.1", proxy.port), 2)
        sock.settimeout(2)
        sock.sendall(
            (
                "GET http://public.example/ HTTP/1.1\r\n"
                "Host: public.example\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode()
        )
        body = _read_http(sock)
        sock.close()
        assert body.startswith(b"HTTP/1.1 502")
        assert b"secret-dns-body" not in body
        assert dials == []


def test_proxy_allows_rfc1918_target_and_blocks_cross_host_private():
    box: dict = {"event": threading.Event()}

    def resolver(host: str):
        return [ipaddress.ip_address(host)]

    with CaptureProxy(
        "http://10.1.2.3/",
        timeout=2,
        resolver=resolver,
        connector=_connector_factory(box),
    ) as proxy:
        ok = _exchange(
            proxy,
            (
                "GET http://10.1.2.3/a.png HTTP/1.1\r\n"
                "Host: 10.1.2.3\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode(),
            box,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        )
        assert ok.startswith(b"HTTP/1.1 200")
        assert box["dial"] == ("10.1.2.3", 80)
        box["event"] = threading.Event()
        sock = socket.create_connection(("127.0.0.1", proxy.port), 2)
        sock.settimeout(2)
        sock.sendall(
            (
                "GET http://10.9.9.9/a.png HTTP/1.1\r\n"
                "Host: 10.9.9.9\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode()
        )
        denied = _read_http(sock)
        sock.close()
        assert denied.startswith(b"HTTP/1.1 403")
        assert box["dials"] == [("10.1.2.3", 80)]


def test_proxy_requires_auth_and_closes_after_exit():
    with CaptureProxy("http://203.0.113.10/", timeout=2) as proxy:
        port = proxy.port
        sock = socket.create_connection(("127.0.0.1", port), 2)
        sock.settimeout(2)
        sock.sendall(b"GET http://203.0.113.10/ HTTP/1.1\r\nHost: 203.0.113.10\r\n\r\n")
        denied = _read_http(sock)
        sock.close()
        assert denied.startswith(b"HTTP/1.1 407")
        assert proxy.password.encode() not in denied
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 0.4)


def test_proxy_https_sni_is_the_hostname_not_the_pinned_address(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "public.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    seen: dict[str, str] = {}

    def sni_cb(ssl_sock, server_name, ssl_ctx):
        del ssl_sock, ssl_ctx
        seen["sni"] = server_name or ""
        return None

    server_ctx.sni_callback = sni_cb
    ready = threading.Event()
    ports: list[int] = []

    def serve() -> None:
        listener = socket.create_server(("127.0.0.1", 0))
        ports.append(listener.getsockname()[1])
        ready.set()
        conn, _addr = listener.accept()
        try:
            tls = server_ctx.wrap_socket(conn, server_side=True)
            tls.settimeout(2)
            try:
                tls.recv(32)
            except OSError:
                pass
            tls.close()
        finally:
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    assert ready.wait(2)
    dials: list[tuple[str, int]] = []

    def connector(ip: str, port: int, timeout: float) -> socket.socket:
        dials.append((ip, port))
        return socket.create_connection(("127.0.0.1", ports[0]), timeout)

    def resolver(host: str):
        assert host == "public.example"
        return [ipaddress.ip_address("1.1.1.1")]

    with CaptureProxy(
        "https://public.example/",
        timeout=3,
        resolver=resolver,
        connector=connector,
        worker_token="worker-bearer-secret",
    ) as proxy:
        client = socket.create_connection(("127.0.0.1", proxy.port), 2)
        client.settimeout(3)
        client.sendall(
            (
                "CONNECT public.example:443 HTTP/1.1\r\n"
                "Host: public.example:443\r\n"
                f"Proxy-Authorization: {_proxy_auth(proxy)}\r\n"
                "\r\n"
            ).encode()
        )
        established = _read_http(client)
        assert established.startswith(b"HTTP/1.1 200")
        assert b"1.1.1.1" not in established
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        tls = client_ctx.wrap_socket(client, server_hostname="public.example")
        tls.sendall(b"GET / HTTP/1.1\r\nHost: public.example\r\n\r\n")
        tls.close()
    assert dials == [("1.1.1.1", 443)]
    assert seen["sni"] == "public.example"
