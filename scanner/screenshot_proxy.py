"""Per-capture forward proxy for the screenshot worker.

``page.route`` sees the URL Chromium intends to open. Chromium resolves DNS
after ``route.continue_()``, so a hostname check is not a pin: a name can
answer the validation lookup with a public address and the connect lookup
with a link-local or metadata address. This proxy is the boundary that
actually dials. It resolves each connection itself and connects to one
address that already passed policy. The browser keeps the original Host
header and, for TLS, the original SNI; the proxy does not terminate TLS.

The proxy listens on 127.0.0.1 only, on an ephemeral port, and requires a
fresh password. It is started for one capture and closed in ``finally``.
Startup, DNS, and dial failures are empty proxy errors — no exception text
and no upstream bytes.

Playwright 1.65 forces loopback *through* the proxy (``<-loopback>``) unless
``PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK`` is set or ``bypass``
already names a loopback token. An empty bypass does not pin that. The
worker therefore passes ``bypass="<-loopback>"`` so the flag is the same in
both modes, and Chromium is launched with ``--proxy-bypass-list=<-loopback>``
so a direct launch cannot grow a bypass the context did not ask for.
"""

from __future__ import annotations

import base64
import ipaddress
import secrets
import socket
import socketserver
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

from scanner.pipeline.safe_http import is_public_address

Resolver = Callable[[str], list]
Connector = Callable[[str, int, float], socket.socket]

_MAX_HEADER = 32 * 1024
_MAX_BODY = 16 * 1024 * 1024
_MAX_CONNECTIONS = 32
_PROXY_USER = "capture"

_RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_ULA = ipaddress.IPv6Network("fc00::/7")
_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_CLASS_D = ipaddress.IPv4Network("224.0.0.0/4")
_CLASS_E = ipaddress.IPv4Network("240.0.0.0/4")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
# Prefixes that embed IPv4 at an operator-chosen or retired offset. Judging
# them as global IPv6 would hide a private or metadata destination. The
# well-known NAT64 prefix is not in this list: its embedded IPv4 is fixed
# in the low 32 bits and is classified by that IPv4 address.
_EMBEDDED_REFUSED = (
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("::/96"),
)
_IMDS_V4 = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
        ipaddress.IPv4Address("100.100.100.200"),
        # Azure wire server. Not link-local, so ``is_global`` would pass it.
        # The worker NetworkPolicy also excepts this /32 from 0.0.0.0/0.
        ipaddress.IPv4Address("168.63.129.16"),
    }
)
_IMDS_V6 = frozenset({ipaddress.IPv6Address("fd00:ec2::254")})
# Deprecated site-local (RFC 3879). ``ipaddress`` calls it global.
_SITE_LOCAL = ipaddress.IPv6Network("fec0::/10")
_BLOCKED_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
    }
)
# mDNS and name-resolution special-use names. Resolving them is not a capture.
_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
)
_HOP_HEADERS = frozenset(
    {
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "transfer-encoding",
    }
)


class ProxyDenied(Exception):
    """The destination failed policy. The response body stays empty."""


class ProxyUnavailable(Exception):
    """DNS or dial failed. The response body stays empty."""


def effective_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Address to judge, or None when an embed cannot be judged safely."""
    if isinstance(address, ipaddress.IPv6Address):
        if any(address in network for network in _EMBEDDED_REFUSED):
            return None
        mapped = address.ipv4_mapped
        if mapped is not None:
            return mapped
        if address in _NAT64:
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address


def _forbidden_judged(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv4Address):
        return bool(
            address in _IMDS_V4
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address in _THIS_NET
            or address in _CLASS_D
            or address in _CLASS_E
        )
    return bool(
        address in _IMDS_V6
        or address in _SITE_LOCAL
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    )


def _scan_private(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """RFC1918, CGNAT, or IPv6 ULA. Not loopback, link-local, or metadata."""
    if isinstance(address, ipaddress.IPv4Address):
        return any(address in network for network in _RFC1918) or address in _CGNAT
    return address in _ULA


def classify_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """``forbidden``, ``public``, ``scan_private``, or ``other``.

    ``public`` matches ``safe_http.is_public_address``, including a
    well-known NAT64 address whose embedded IPv4 is public. ``scan_private``
    is an RFC1918/CGNAT/ULA destination the scanner is allowed to open when
    it is the approved target. Everything else (documentation ranges, for
    example) may be that approved target but is not a cross-host subresource.
    """
    if isinstance(address, ipaddress.IPv6Address) and address in _IMDS_V6:
        return "forbidden"
    judged = effective_address(address)
    if judged is None or _forbidden_judged(judged):
        return "forbidden"
    if is_public_address(address):
        return "public"
    if _scan_private(judged):
        return "scan_private"
    return "other"


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def obfuscated_ip_host(host: str) -> bool:
    """Decimal, octal, hex, and short dotted forms Chromium would still dial."""
    if "%" in host or host.lower().startswith("0x"):
        return True
    if host.isdigit():
        return True
    parts = host.split(".")
    if not parts or not all(part.isdigit() for part in parts):
        return False
    if len(parts) != 4:
        return True
    return any(len(part) > 1 and part.startswith("0") for part in parts)


def blocked_name(host: str) -> bool:
    name = host.lower().rstrip(".")
    return name in _BLOCKED_NAMES or name.endswith(_BLOCKED_SUFFIXES)


def initial_host_forbidden(host: str) -> bool:
    """True when a capture URL must be rejected before navigation."""
    if not host or blocked_name(host) or obfuscated_ip_host(host):
        return True
    literal = parse_ip_literal(host)
    if literal is None:
        return False
    return classify_address(literal) == "forbidden"


def target_host_port(url: str) -> tuple[str, int] | None:
    """Host and effective port. Scheme may differ; the numeric port may not."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        explicit = parts.port
    except ValueError:
        return None
    if explicit is not None and not 1 <= explicit <= 65535:
        return None
    port = explicit if explicit is not None else (443 if parts.scheme == "https" else 80)
    return parts.hostname.lower(), port


def hosts_equal(left: str, right: str) -> bool:
    a = left.lower().rstrip(".")
    b = right.lower().rstrip(".")
    if a == b:
        return True
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


def browser_request_allowed(approved: str, candidate: str, *, main_navigation: bool) -> bool:
    """URL-level decision for ``page.route``.

    Main-document navigation stays on the approved host:port. A subresource
    (image, script, fetch, stylesheet, iframe) may stay there or target a
    literal public address. A cross-host hostname is allowed through to the
    proxy, which is what resolves it; this function cannot see DNS.
    """
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if parts.username is not None or parts.password is not None:
        return False
    host = parts.hostname
    if not host or blocked_name(host) or obfuscated_ip_host(host):
        return False
    literal = parse_ip_literal(host)
    if literal is not None and classify_address(literal) == "forbidden":
        return False
    approved_target = target_host_port(approved)
    candidate_target = target_host_port(candidate)
    if approved_target is None or candidate_target is None:
        return False
    same = hosts_equal(approved_target[0], candidate_target[0]) and (
        approved_target[1] == candidate_target[1]
    )
    if main_navigation or same:
        return same
    if literal is None:
        return True
    return classify_address(literal) == "public"


def decide_dial(
    approved_url: str,
    dest_host: str,
    dest_port: int,
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> str:
    """One pinned address to connect to, or raise ``ProxyDenied``.

    Any forbidden address in the set rejects the connection, including a
    public answer mixed with metadata. Cross-host destinations must be
    entirely public. The approved host:port may be RFC1918, but not a mix
    of private and public answers for the same name.
    """
    if not addresses:
        raise ProxyUnavailable("unresolved")
    approved = target_host_port(approved_url)
    if approved is None or not dest_host or not 1 <= dest_port <= 65535:
        raise ProxyDenied("target")
    classes = [classify_address(address) for address in addresses]
    if any(kind == "forbidden" for kind in classes):
        raise ProxyDenied("forbidden")
    same = hosts_equal(dest_host, approved[0]) and dest_port == approved[1]
    if same:
        if "scan_private" in classes and ("public" in classes or "other" in classes):
            raise ProxyDenied("mixed")
        return str(addresses[0])
    if any(kind != "public" for kind in classes):
        raise ProxyDenied("cross")
    return str(addresses[0])


def resolve_host(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Literal or every ``getaddrinfo`` answer. Unresolvable is an empty list."""
    literal = parse_ip_literal(host)
    if literal is not None:
        return [literal]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    found: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return found


def _format_host(host: str, port: int, scheme: str) -> str:
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    if port == default:
        return shown
    return f"{shown}:{port}"


def _read_headers(sock: socket.socket, limit: int) -> tuple[bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) > limit:
            raise ProxyDenied("headers")
        chunk = sock.recv(min(4096, limit + 4 - len(data)))
        if not chunk:
            raise ProxyDenied("closed")
        data.extend(chunk)
    raw = bytes(data)
    head, _, rest = raw.partition(b"\r\n\r\n")
    if len(head) > limit:
        raise ProxyDenied("headers")
    return head, rest


def _parse_request(head: bytes) -> tuple[str, str, list[tuple[str, str]]]:
    text = head.decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        raise ProxyDenied("request")
    bits = lines[0].split(" ")
    if len(bits) < 2:
        raise ProxyDenied("request")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return bits[0].upper(), bits[1], headers


def _parse_connect(target: str) -> tuple[str, int]:
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        host, sep, port_text = target.rpartition(":")
        if not sep:
            raise ProxyDenied("connect")
    if not host or not port_text:
        raise ProxyDenied("connect")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ProxyDenied("connect") from exc
    if not 1 <= port <= 65535:
        raise ProxyDenied("connect")
    return host, port


def _basic_ok(value: str, username: str, password: str) -> bool:
    scheme, _, token = value.strip().partition(" ")
    if scheme.lower() != "basic" or not token.strip():
        return False
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    got_user, sep, got_password = decoded.partition(":")
    if not sep:
        return False
    return secrets.compare_digest(got_user, username) and secrets.compare_digest(
        got_password, password
    )


def _reply(sock: socket.socket, status: int, reason: str) -> None:
    raw = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    try:
        sock.sendall(raw)
    except OSError:
        return


def _pump(src: socket.socket, dst: socket.socket, limit: int, deadline: float, counter: list[int]) -> None:
    try:
        while counter[0] < limit and time.monotonic() < deadline:
            src.settimeout(min(0.5, max(0.05, deadline - time.monotonic())))
            try:
                data = src.recv(16384)
            except TimeoutError:
                continue
            except OSError:
                return
            if not data:
                return
            counter[0] += len(data)
            if counter[0] > limit:
                return
            dst.sendall(data)
    except Exception:
        return
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _bidi(left: socket.socket, right: socket.socket, limit: int, deadline: float) -> None:
    counter = [0]
    threads = [
        threading.Thread(target=_pump, args=(left, right, limit, deadline, counter), daemon=True),
        threading.Thread(target=_pump, args=(right, left, limit, deadline, counter), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        remaining = deadline - time.monotonic()
        thread.join(timeout=max(0.1, remaining))
    # A stalled peer must not hold the connection slot until process exit.
    # ``_pump`` only notices the deadline on its next ``recv`` timeout.
    for sock in (left, right):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class _ProxyServer(socketserver.ThreadingTCPServer):
    # Ephemeral port. Reuse would let another process bind the same port in
    # the TIME_WAIT window after close and answer the next capture.
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 16

    def handle_error(self, request: object, client_address: object) -> None:
        return


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        proxy: CaptureProxy = self.server.proxy  # type: ignore[attr-defined]
        proxy.serve_client(self.request)


class CaptureProxy:
    """Loopback HTTP proxy for a single capture. Not safe to share across captures."""

    def __init__(
        self,
        approved_url: str,
        *,
        timeout: float = 15.0,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        worker_token: str = "",
    ) -> None:
        self.approved_url = approved_url
        self.timeout = timeout if timeout > 0 else 15.0
        self._resolver = resolver or resolve_host
        self._connector = connector or _default_connect
        self.worker_token = worker_token
        self.username = _PROXY_USER
        self.password = secrets.token_urlsafe(32)
        self._httpd: _ProxyServer | None = None
        self._thread: threading.Thread | None = None
        self._slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        self._closed = False
        self._started = False

    @property
    def port(self) -> int:
        if self._httpd is None:
            return 0
        return int(self._httpd.server_address[1])

    def playwright_proxy(self) -> dict[str, str]:
        """Proxy dict for Playwright.

        ``<-loopback>`` is Chromium's "do not bypass the proxy for loopback".
        Playwright 1.65 prepends that token itself unless
        ``PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK`` is set, in
        which case an omitted bypass becomes "no bypass list" and loopback
        leaves the proxy. Passing the token explicitly keeps both modes on
        the proxy. It is not a host exclusion.
        """
        return {
            "server": f"http://127.0.0.1:{self.port}",
            "username": self.username,
            "password": self.password,
            "bypass": "<-loopback>",
        }

    def start(self) -> None:
        if self._started:
            return
        server = _ProxyServer(("127.0.0.1", 0), _Handler)
        server.proxy = self  # type: ignore[attr-defined]
        host = server.server_address[0]
        port = int(server.server_address[1])
        if host != "127.0.0.1" or port <= 0:
            server.server_close()
            raise RuntimeError("proxy failed to bind loopback")
        self._httpd = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="screenshot-capture-proxy",
            daemon=True,
        )
        self._thread.start()
        self._started = True

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        httpd = self._httpd
        thread = self._thread
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=3)

    def __enter__(self) -> CaptureProxy:
        self.start()
        return self

    def __exit__(self, *args: object) -> bool:
        self.close()
        return False

    def _authorized(self, headers: list[tuple[str, str]]) -> bool:
        for name, value in headers:
            if name.lower() == "proxy-authorization":
                return _basic_ok(value, self.username, self.password)
        return False

    def _sensitive(self, value: str) -> bool:
        if self.password and self.password in value:
            return True
        return bool(self.worker_token) and self.worker_token in value

    def _lookup(self, host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        literal = parse_ip_literal(host)
        if literal is not None:
            return [literal]
        try:
            found = list(self._resolver(host))
        except (ProxyDenied, ProxyUnavailable):
            raise
        except Exception as exc:
            raise ProxyUnavailable("dns") from exc
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for item in found:
            if isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                addresses.append(item)
                continue
            try:
                addresses.append(ipaddress.ip_address(str(item)))
            except ValueError as exc:
                raise ProxyUnavailable("dns") from exc
        if not addresses:
            raise ProxyUnavailable("dns")
        return addresses

    def _dial(self, host: str, port: int) -> tuple[str, socket.socket]:
        pinned = decide_dial(self.approved_url, host, port, self._lookup(host))
        try:
            upstream = self._connector(pinned, port, self.timeout)
        except (ProxyDenied, ProxyUnavailable):
            raise
        except Exception as exc:
            raise ProxyUnavailable("connect") from exc
        return pinned, upstream

    def _read_body(self, sock: socket.socket, headers: list[tuple[str, str]], rest: bytes) -> bytes:
        length = 0
        for name, value in headers:
            lowered = name.lower()
            if lowered == "transfer-encoding":
                raise ProxyDenied("chunked")
            if lowered == "content-length":
                try:
                    length = int(value)
                except ValueError as exc:
                    raise ProxyDenied("length") from exc
        if length < 0 or length > _MAX_BODY:
            raise ProxyDenied("length")
        data = bytearray(rest)
        while len(data) < length:
            chunk = sock.recv(min(65536, length - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data[:length])

    def _rewrite(
        self,
        method: str,
        parts: object,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> bytes:
        path = parts.path or "/"  # type: ignore[attr-defined]
        query = parts.query  # type: ignore[attr-defined]
        if query:
            path = f"{path}?{query}"
        lines = [f"{method} {path} HTTP/1.1"]
        host_seen = False
        for name, value in headers:
            if name.lower() in _HOP_HEADERS or self._sensitive(value):
                continue
            if name.lower() == "host":
                host_seen = True
            lines.append(f"{name}: {value}")
        if not host_seen:
            hostname = parts.hostname  # type: ignore[attr-defined]
            # ``urlsplit.port`` is None for the scheme default and raises on a
            # non-numeric port. This path only forwards ``http``.
            try:
                port = parts.port or 80  # type: ignore[attr-defined]
            except ValueError as exc:
                raise ProxyDenied("url") from exc
            lines.append(f"Host: {_format_host(hostname, port, parts.scheme)}")  # type: ignore[attr-defined]
        lines.append("Connection: close")
        return "\r\n".join(lines).encode("iso-8859-1", errors="replace") + b"\r\n\r\n" + body

    def _forward_http(
        self,
        client: socket.socket,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        rest: bytes,
    ) -> None:
        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            raise ProxyDenied("url")
        try:
            port = parts.port or 80
        except ValueError as exc:
            raise ProxyDenied("url") from exc
        _pinned, upstream = self._dial(parts.hostname, port)
        try:
            body = self._read_body(client, headers, rest)
            upstream.settimeout(self.timeout)
            upstream.sendall(self._rewrite(method, parts, headers, body))
            _pump(upstream, client, _MAX_BODY, time.monotonic() + self.timeout, [0])
        finally:
            upstream.close()

    def _tunnel(self, client: socket.socket, host: str, port: int, rest: bytes) -> None:
        _pinned, upstream = self._dial(host, port)
        try:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            _bidi(client, upstream, _MAX_BODY, time.monotonic() + self.timeout)
        finally:
            upstream.close()

    def _dispatch(self, client: socket.socket) -> None:
        head, rest = _read_headers(client, _MAX_HEADER)
        method, target, headers = _parse_request(head)
        if not self._authorized(headers):
            _reply(client, 407, "proxy_auth")
            return
        try:
            if method == "CONNECT":
                host, port = _parse_connect(target)
                self._tunnel(client, host, port, rest)
                return
            self._forward_http(client, method, target, headers, rest)
        except ProxyDenied:
            _reply(client, 403, "forbidden")
        except ProxyUnavailable:
            _reply(client, 502, "bad_gateway")

    def serve_client(self, client: socket.socket) -> None:
        if not self._slots.acquire(blocking=False):
            _reply(client, 503, "unavailable")
            client.close()
            return
        try:
            client.settimeout(self.timeout)
            try:
                self._dispatch(client)
            except ProxyDenied:
                _reply(client, 403, "forbidden")
            except ProxyUnavailable:
                _reply(client, 502, "bad_gateway")
            except Exception:
                _reply(client, 502, "bad_gateway")
        finally:
            self._slots.release()
            try:
                client.close()
            except OSError:
                pass


def _default_connect(ip: str, port: int, timeout: float) -> socket.socket:
    """Dial the pinned address. The hostname is not passed to the socket."""
    return socket.create_connection((ip, port), timeout)
