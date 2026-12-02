"""ASGI middleware that runs before request-body parsing.

Kept as raw ASGI (not ``BaseHTTPMiddleware``) precisely because the body cap
below has to be decided from the request headers, before Starlette/FastAPI
buffers and JSON-parses the payload. The request-id layer at the bottom is raw
ASGI for the neighbouring reason: it has to bind the correlation id before any
other layer can log, the body-cap rejections that never reach a route included.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.db import tenant_scope
from api.request_context import (
    REQUEST_ID_HEADER,
    new_request_id,
    reset_request_id,
    sanitize_request_id,
    set_request_id,
)
from api.services import metrics as metrics_service

LOG = logging.getLogger("shapoclyack.api")

_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


class BodySizeLimitMiddleware:
    """Reject oversized (or unmeasurable) bodies on the guarded paths.

    Agent_plan.md S9, decision 1: the endpoint-inventory contract has a hard
    ``OCTO_ENDPOINT_INVENTORY_MAX_BODY_BYTES`` cap enforced *before* JSON
    parsing, so a hostile or broken collector cannot make the API buffer and
    parse an arbitrarily large document just to have per-field limits reject it
    afterwards.

    A request without ``Content-Length`` (chunked/streaming upload) is answered
    with ``411 Length Required`` rather than being read to find out how big it
    is — the inventory contract is a single bounded JSON document, so a
    length-less body is out of contract by definition.

    The agent results upload (#222) is guarded by a second instance of this
    middleware with its own cap: ``POST /api/agent/jobs/{job_id}/results``
    carries a whole run archive as multipart, and the route read it in full
    before this. Both guarded contracts send a single in-memory body, so the
    ``411`` for a length-less request holds for the results path too.
    ``count_endpoint_submissions`` is what separates them: the inventory counter
    below describes endpoint submissions and would be a lie on the agent path.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int,
        paths: tuple[str, ...] = (),
        path_patterns: tuple[str, ...] = (),
        count_endpoint_submissions: bool = True,
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.paths = paths
        # For routes whose identity is not a prefix: `/api/agent/jobs/{job_id}/
        # results` shares its prefix with the claim endpoint, and capping the
        # claim body at the archive size would guard the wrong contract.
        self.path_patterns = tuple(re.compile(pattern) for pattern in path_patterns)
        self.count_endpoint_submissions = count_endpoint_submissions

    def _guards(self, path: str) -> bool:
        if any(path.startswith(prefix) for prefix in self.paths):
            return True
        return any(pattern.match(path) is not None for pattern in self.path_patterns)

    async def _reject(self, send: Send, *, status_code: int, detail: str) -> None:
        # Same counter the route uses, so body-cap rejections show up in the
        # submission outcome breakdown instead of vanishing before the handler.
        if self.count_endpoint_submissions:
            metrics_service.ENDPOINT_SUBMISSIONS_TOTAL.labels(
                "too_large" if status_code == 413 else "invalid"
            ).inc()
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "") not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if not self._guards(path):
            await self.app(scope, receive, send)
            return

        raw_length: bytes | None = None
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                raw_length = value
                break

        if raw_length is None:
            await self._reject(
                send,
                status_code=411,
                detail="Content-Length is required on this endpoint",
            )
            return
        try:
            length = int(raw_length)
        except ValueError:
            await self._reject(send, status_code=400, detail="invalid Content-Length header")
            return
        if length > self.max_bytes:
            await self._reject(
                send,
                status_code=413,
                detail=f"request body {length} bytes exceeds limit {self.max_bytes}",
            )
            return

        await self.app(scope, receive, send)


class _BodyTooLarge(HTTPException):
    """Raised from the wrapped ``receive`` once a body outgrows its cap.

    A Starlette ``HTTPException`` on purpose: FastAPI turns any other exception
    raised while it reads the body into a 400 "error parsing the body", but
    re-raises this one, and the ``ExceptionMiddleware`` inside this layer then
    answers it as the 413 it is.
    """


class RequestBodyLimitMiddleware:
    """Cap every request body, measured or not (#320).

    :class:`BodySizeLimitMiddleware` above guards two contracts and answers a
    length-less body there with 411. Everything else had no cap at all: a JSON
    route parsed whatever arrived, however big, before Pydantic's per-field
    limits ever ran. This layer is the floor under every route — ``max_bytes``
    by default, a route's own larger cap where ``overrides`` names one.

    Two checks, because a body can arrive two ways. A ``Content-Length`` over
    the cap is refused before a byte is read. A chunked body has no length to
    read, so the bytes are counted as the app pulls them through ``receive``,
    and the first chunk past the cap ends the request with a 413 — the app
    has buffered at most one chunk beyond the limit, never the whole body.
    Refusing length-less bodies outright, as the guarded paths do, would be
    simpler and would break every client that streams a request.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int,
        overrides: tuple[tuple[str, int], ...] = (),
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        # ``(pattern, max_bytes)`` matched against the path in order; the first
        # match wins. Patterns, like ``path_patterns`` above, because several
        # of the large routes carry an id in the middle of the path.
        self.overrides = tuple((re.compile(pattern), limit) for pattern, limit in overrides)

    def limit_for(self, path: str) -> int:
        for pattern, limit in self.overrides:
            if pattern.match(path) is not None:
                return limit
        return self.max_bytes

    @staticmethod
    async def _reject(send: Send, *, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(scope.get("path", ""))

        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    length = int(value)
                except ValueError:
                    await self._reject(send, status_code=400, detail="invalid Content-Length header")
                    return
                if length > limit:
                    await self._reject(
                        send,
                        status_code=413,
                        detail=f"request body {length} bytes exceeds limit {limit}",
                    )
                    return
                break

        received = 0
        response_started = False

        async def _counting_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge(
                        status_code=413,
                        detail=f"request body exceeds limit {limit}",
                    )
            return message

        async def _tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _counting_receive, _tracking_send)
        except _BodyTooLarge as exc:
            # Normally answered further in, by the exception middleware; this
            # catches a reader outside FastAPI's routing (a raw ASGI mount).
            if response_started:
                raise
            await self._reject(send, status_code=413, detail=str(exc.detail))


class SecurityHeadersMiddleware:
    """Inject defensive HTTP security headers on all responses.

    Enforces:
    - X-Content-Type-Options: nosniff
    - X-Frame-Options: DENY (clickjacking protection)
    - X-XSS-Protection: 1; mode=block
    - Referrer-Policy: strict-origin-when-cross-origin
    - Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
    - Cross-Origin-Opener-Policy: same-origin
    - Content-Security-Policy (CSP)
    - Strict-Transport-Security (HSTS) when configured
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        enable_hsts: bool = False,
        content_security_policy: str | None = None,
    ) -> None:
        self.app = app
        self.enable_hsts = enable_hsts
        self.csp = content_security_policy or (
            "default-src 'self'; "
            # script-src has no 'unsafe-inline'. The static export's theme
            # bootstrap is /appearance-boot.js, and `npm run build` moves
            # Next's inline flight scripts into blocking files under
            # /_next/static/csp/ (web-next/scripts/externalize-inline-scripts.mjs).
            # style-src keeps 'unsafe-inline': Radix scroll-lock
            # (react-remove-scroll) injects a <style> element when a dialog
            # or select opens, and a file-only style-src drops it so the page
            # behind the dialog keeps scrolling.
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                existing_keys = {k.lower() for k, _ in raw_headers}

                sec_headers: list[tuple[bytes, bytes]] = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"x-xss-protection", b"1; mode=block"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                ]
                if self.csp:
                    sec_headers.append((b"content-security-policy", self.csp.encode("utf-8")))
                if self.enable_hsts:
                    sec_headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))

                for k, v in sec_headers:
                    if k not in existing_keys:
                        raw_headers.append((k, v))

                message["headers"] = raw_headers
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class RequestIdMiddleware:
    """Bind a correlation id to the request and echo it back (#330).

    Reads ``X-Request-Id`` from the caller when it is a value we are willing to
    put in a log line and a response header (see
    :func:`api.request_context.sanitize_request_id`), and mints a uuid4 hex
    otherwise. An id that fails validation is *replaced*, not escaped: a client
    whose id we had to rewrite cannot correlate on it anyway.

    Raw ASGI rather than ``BaseHTTPMiddleware``, like the two classes above.
    Installed by :func:`install_request_id_middleware` rather than by
    ``app.add_middleware``, because "outermost" has to mean outside Starlette's
    own ``ServerErrorMiddleware`` too — see that function.

    The OTel span attribute is set from the ``http.response.start`` hook rather
    than on the way in: ``FastAPIInstrumentor`` is installed *inside* this
    middleware (``tracing.configure`` runs before ``create_app`` adds this one),
    so on the way in there is no server span yet, while the response-start
    message is sent from within it.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        supplied: str | None = None
        wanted = REQUEST_ID_HEADER.lower().encode("ascii")
        for name, value in scope.get("headers", []):
            if name.lower() == wanted:
                supplied = value.decode("latin-1", "replace")
                break
        request_id = sanitize_request_id(supplied) or new_request_id()

        async def _send_with_id(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                _annotate_span(request_id)
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                header_name = REQUEST_ID_HEADER.encode("ascii")
                if not any(k.lower() == wanted for k, _ in raw_headers):
                    raw_headers.append((header_name, request_id.encode("ascii")))
                message["headers"] = raw_headers
            await send(message)

        token = set_request_id(request_id)
        try:
            await self.app(scope, receive, _send_with_id)
        except Exception:
            # By the time an unhandled exception reaches here, the 500 for it
            # has already been written by ``ServerErrorMiddleware`` — which
            # this layer wraps, so it went out through ``_send_with_id`` and
            # carries the header like every other response. The log line is
            # written here, where the id is still bound: uvicorn's own
            # "Exception in ASGI application" is emitted one frame above this
            # contextvar, i.e. with ``request_id=""`` (#330). The exception is
            # then re-raised all the same — swallowing it would change ASGI
            # semantics for everything outside (``TestClient`` with
            # ``raise_server_exceptions``, uvicorn's error accounting), and a
            # duplicate line without an id is a smaller cost than a server that
            # never sees its own crashes.
            LOG.exception(
                "unhandled exception serving %s %s",
                scope.get("method", "?"),
                scope.get("path", "?"),
            )
            raise
        finally:
            reset_request_id(token)


class TenantScopeMiddleware:
    """Open every HTTP request in the *undeclared* tenant scope (#311).

    From here until a route's guard says which tenant the request acts for —
    or that it acts for none — a transaction that touches a tenant table fails
    instead of reading as the connecting role. That is the difference between a
    second line and a formality: a request whose tenant nobody declared is
    exactly the request a forgotten ``WHERE`` would leak through. Outside a
    request (workers, startup, CLIs) nothing is bound, and the scope is
    ``system``. See ``api/db/tenant_scope.py``.

    Raw ASGI and installed with the request-id layer, outside everything else,
    so no middleware, dependency or background task of the request runs before
    the scope exists.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = tenant_scope.bind_request()
        try:
            await self.app(scope, receive, send)
        finally:
            tenant_scope.reset_request(token)


def install_request_id_middleware(app: Any) -> None:
    """Wrap ``app``'s middleware stack in :class:`RequestIdMiddleware` (#330).

    ``app.add_middleware`` cannot express what this layer needs. Starlette
    builds ``ServerErrorMiddleware`` *outside* everything added that way, and
    that is where an unhandled exception becomes a 500 — sent through the send
    callable of whatever wraps it, which with ``add_middleware`` is uvicorn's
    own. So the single response in the API that most needs a correlation id was
    the only one without an ``X-Request-Id`` header, and
    docs/api-and-rbac.md's "every response carries" was false for it.

    Building the stack here rather than letting the first request build it is
    the price: ``add_middleware`` raises afterwards, so this is called last in
    ``create_app``.

    :class:`TenantScopeMiddleware` goes in here too, just inside the request
    id, for the same reason: it has to be outside everything, and the stack can
    only be built once (#311).
    """
    app.middleware_stack = RequestIdMiddleware(
        TenantScopeMiddleware(app.build_middleware_stack())
    )


# Resolved once, not per response: OpenTelemetry is an optional dependency of
# this install (``api/services/tracing.py`` degrades to a warning without it),
# and a missing package must not turn every response into a 500 — nor an
# ImportError into per-request work.
try:  # pragma: no cover - depends on the install's extras
    from opentelemetry import trace as _otel_trace
except ImportError:  # pragma: no cover - depends on the install's extras
    _otel_trace = None  # type: ignore[assignment]


def _annotate_span(request_id: str) -> None:
    """Put the correlation id on the active span, when tracing is on.

    With tracing off but the package present, ``get_current_span()`` answers the
    non-recording span and ``set_attribute`` is a no-op, so this costs one
    attribute lookup on an installation that exports nothing.
    """
    if _otel_trace is None:  # pragma: no cover - depends on the install's extras
        return
    _otel_trace.get_current_span().set_attribute("shapoclyack.request_id", request_id)
