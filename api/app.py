from __future__ import annotations

import copy as copy_module
import hmac
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.routing import APIRoute
from starlette.routing import Mount

from api.versioning import ApiVersionMiddleware, deprecation_headers

from api import __version__
from api.auth import get_settings
from api.db import engine as db_engine
from api.db import tenant_scope
from api.middleware import (
    BodySizeLimitMiddleware,
    RequestBodyLimitMiddleware,
    SecurityHeadersMiddleware,
    install_request_id_middleware,
)
from api.request_context import REQUEST_ID_HEADER
from api.routes import agent_certificates as agent_certificates_routes
from api.routes import agents as agents_routes
from api.routes import audit as audit_routes
from api.routes import rbac as rbac_routes
from api.routes import assets as assets_routes
from api.routes import asset_groups as asset_groups_routes
from api.routes import problems as problems_routes
from api.routes import remediation_campaigns as campaigns_routes
from api.routes import auth as auth_routes
from api.routes import endpoint_inventory as endpoint_inventory_routes
from api.routes import jobs as jobs_routes
from api.routes import maintenance as maintenance_routes
from api.routes import local_operator as local_operator_routes
from api.routes import operator_evidence as operator_evidence_routes
from api.routes import operator_actions as operator_actions_routes
from api.routes import operator_remediation as operator_remediation_routes
from api.routes import operator_comparison as operator_comparison_routes
from api.routes import operator_planner as operator_planner_routes
from api.routes import operator_settings as operator_settings_routes
from api.routes import mcp as mcp_routes
from api.routes import mfa as mfa_routes
from api.routes import passkeys as passkeys_routes
from api.routes import promoted_domains as promoted_domains_routes
from api.routes import adoption as adoption_routes
from api.routes import usage as usage_routes
from api.routes import compliance as compliance_routes
from api.routes import config as config_routes
from api.routes import reports as reports_routes
from api.routes import saved_views as saved_views_routes
from api.routes import retention as retention_routes
from api.routes import tenant_lifecycle as tenant_lifecycle_routes
from api.routes import runs as runs_routes
from api.routes import schedules as schedules_routes
from api.routes import brand_watch as brand_watch_routes
from api.routes import scim as scim_routes
from api.routes import scim_tokens as scim_tokens_routes
from api.routes import service_tokens as service_tokens_routes
from api.routes import system as system_routes
from api.routes import users as users_routes
from api.routes import vulnerabilities as vulnerabilities_routes
from api.routes import retro_match as retro_match_routes
from api.routes import notification_channels as notification_channels_routes
from api.routes import webhooks as webhooks_routes
from api.routes import wordlists as wordlists_routes
from api.routes import licensing as licensing_routes
from api.schemas import HealthResponse, SsoStatus
from api.settings import Settings
from api.services import agent_deployer
from api.services import asset_import
from api.services import agents as agents_service
from api.services import audit as audit_service
from api.services import rbac as rbac_service
from api.services import auth_audit
from api.services import ch_ingest_worker
from api.services import endpoint_inventory as endpoint_inventory_service
from api.services import endpoint_agent_mgmt
from api.services import endpoint_retention
from api.services import health as health_service
from api.services import rate_limit
from api.services import retention_policy
from api.services import screenshot_retention
from api.services import sla_escalation
from api.services import software_match_worker
from api.services import retro_match_worker
from api.services import risk_snapshots, run_retention
from api.services import job_reaper
from api.services import run_publisher
from api.services.compliance import definitions as compliance_definitions
from api.services.crypto import startup as crypto_startup
from api.services.integrations import ticket_sync_worker
from api.services import asset_connector
from api.services import asset_group_worker
from api.services.integrations import webhook_worker
from api.services.integrations import channels as channels_service
from api.services.integrations import webhooks as webhooks_service
from api.services import jobs as jobs_service
from api.services import licensing
from api.services import memberships as memberships_service
from api.services import metrics as metrics_service
from api.services import metrics_sources
from api.services import nats_bus
from api.services import nats_outbox
from api.services import oidc as oidc_service
from api.services import scan_schedules
from api.services.reports import dispatcher as report_dispatcher
from api.services import service_tokens as service_tokens_service
from api.services import scim as scim_service
from api.services import scim_tokens as scim_tokens_service
from api.services import schedule_dispatcher
from api.services import brand_watch_dispatcher
from api.services import tracing as tracing_service
from api.services import tenant_purge
from api.services import tenants as tenants_service
from api.services import users as users_service
from api.services import wordlists as wordlists_service


def warn_if_trusted_proxies_unset(settings) -> bool:
    """Log once at start that client addresses are the socket peer (#323).

    The login limiter and service-token ``allowed_cidrs`` both use that
    address; behind an ingress without ``OCTO_TRUSTED_PROXIES`` it is the
    ingress for every caller. Returns whether the warning was emitted.
    """
    if settings.trusted_proxies:
        return False
    logging.getLogger("shapoclyack.api").warning(
        "OCTO_TRUSTED_PROXIES is empty: client addresses are taken from the socket peer. "
        "Behind an ingress that is the ingress itself, so the login rate limiter shares one "
        "bucket and service-token allowed_cidrs see the ingress address. Set it to the "
        "ingress controller's addresses (docs/configuration.md)."
    )
    return True


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    warn_if_trusted_proxies_unset(settings)
    if settings.nats_url:
        nats_bus.startup_bus(settings.nats_url)
    if settings.ch_ingest_enabled and settings.nats_url and settings.clickhouse_url:
        ch_ingest_worker.start_worker(
            nats_url=settings.nats_url,
            clickhouse_url=settings.clickhouse_url,
            settings=settings,
        )
    # Drains the publications the broker refused while it was down. Safe in
    # every replica without leader election — rows are claimed with FOR UPDATE
    # SKIP LOCKED — and it is what a relaxed NATS readiness check is paid for:
    # without it, a broker outage would be silently missing analytics behind an
    # API that answers 200 (P2, docs/architecture-review-2026-09-18.ru.md).
    nats_outbox.start_worker(settings)
    # Started in every replica, but dispatches only in the one holding the
    # advisory lock (ROADMAP P1.6).
    schedule_dispatcher.start_worker(settings)
    brand_watch_dispatcher.start_worker(settings)
    endpoint_retention.start_worker(settings)
    screenshot_retention.start_worker(settings)
    run_retention.start_worker(settings)
    risk_snapshots.start_worker(settings)
    # Leader-locked, unlike the retention sweeps above: it takes no
    # per-row claim, so a second replica would re-match the same devices
    # and write the same lifecycle events twice.
    software_match_worker.start_worker(settings)
    # Leader-locked for the same reason, plus one: it publishes new_cve events,
    # which a second replica would send twice (docs/retro-cve-matching.md).
    retro_match_worker.start_worker(settings)
    # Leader-locked like the scan dispatcher above, and for a stronger
    # reason: a duplicate scan is wasted work, a duplicate report is a
    # second PDF in a customer's inbox.
    report_dispatcher.start_worker(settings)
    # Leader-locked for the same reason as the report dispatcher: every replica
    # would otherwise wake for the same overdue finding. The notifications are
    # de-duplicated by ``workflow_event_markers`` on top of that, because the
    # lock is not fenced (#349).
    sla_escalation.start_worker(settings)
    # Needs no lock at all, unlike the dispatcher above: expiry is a property
    # of the row, and the sweep takes candidates with FOR UPDATE SKIP LOCKED.
    job_reaper.start_worker(settings)
    # Same reasoning again, and the same claim discipline: a publication owed
    # for an accepted run is due by the row's own clock. It is started even on
    # a replica that never ingests, because the rows it finishes may be the
    # ones a killed peer left behind (``run_publisher._claim_due``).
    run_publisher.start_worker(settings)
    # Same reasoning as the reaper: due-ness is a property of the delivery row
    # and claims are taken with FOR UPDATE SKIP LOCKED, so every replica may
    # dispatch (ROADMAP Phase 10.3).
    webhook_worker.start_worker(settings)
    # Leader-locked, unlike the webhook dispatcher above: reading a tracker
    # back takes no per-row claim, so every replica would poll the same tenant's
    # tickets and write the same lifecycle events (#347).
    ticket_sync_worker.start_worker(settings)
    asset_connector.start_worker(settings)
    asset_group_worker.start_worker(settings)
    # Every replica, like the run publisher: an approved deletion is claimed
    # with FOR UPDATE SKIP LOCKED and held on a lease its batches renew (#325).
    tenant_purge.start_worker(settings)
    try:
        yield
    finally:
        asset_group_worker.stop_worker()
        tenant_purge.stop_worker()
        ticket_sync_worker.stop_worker()
        webhook_worker.stop_worker()
        run_publisher.stop_worker()
        job_reaper.stop_worker()
        sla_escalation.stop_worker()
        report_dispatcher.stop_worker()
        retro_match_worker.stop_worker()
        software_match_worker.stop_worker()
        risk_snapshots.stop_worker()
        run_retention.stop_worker()
        screenshot_retention.stop_worker()
        tracing_service.shutdown()
        endpoint_retention.stop_worker()
        schedule_dispatcher.stop_worker()
        brand_watch_dispatcher.stop_worker()
        ch_ingest_worker.stop_worker()
        nats_outbox.stop_worker()
        nats_bus.shutdown_bus()
        asset_connector.stop_worker()


def _bearer_matches(request: Request, expected: str) -> bool:
    """Constant-time check of an ``Authorization: Bearer`` header.

    ``hmac.compare_digest`` rather than ``==``: the token is a fixed secret an
    unauthenticated caller may retry without limit, which is exactly the case a
    byte-by-byte comparison leaks a length-proportional signal in.
    """
    scheme, _, presented = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not presented:
        return False
    return hmac.compare_digest(presented.strip(), expected)


#: The methods the HTTP series name as themselves; anything else is ``OTHER``.
_METRIC_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
#: ``path`` of a request no route matched. Not a path, so it cannot collide
#: with a route template, which always starts with ``/``.
UNMATCHED_PATH_LABEL = "<unmatched>"


def _http_metric_labels(request: Request) -> tuple[str, str]:
    """``(method, path)`` labels for the HTTP series, both from a fixed set (#334).

    ``path`` is the matched route's template, which is what makes it a bounded
    label. A request that matched nothing — a 404 on an API serving no console
    build, a CORS preflight the middleware answers before routing — has no
    template, and its raw URL used to stand in: every path a scanner probed
    became one more series on every replica, kept until the process restarted.
    The method is the client's to choose in the same way.
    """
    route = request.scope.get("route")
    path = getattr(route, "path", None) or _mount_template(request) or UNMATCHED_PATH_LABEL
    method = request.method if request.method in _METRIC_METHODS else "OTHER"
    return method, path


def _mount_template(request: Request) -> str | None:
    """``/_next/*`` for a request a ``Mount`` handled (the console's static files).

    A mount never sets ``scope["route"]``, so every file the console build
    served used to be ``<unmatched>``, next to the probes. It does leave the
    mounted app as ``scope["endpoint"]``; the label is the mount's own path from
    the app's route table, never the request's.
    """
    endpoint = request.scope.get("endpoint")
    app = request.scope.get("app")
    if endpoint is None or app is None:
        return None
    for candidate in app.router.routes:
        if isinstance(candidate, Mount) and candidate.app is endpoint:
            return f"{candidate.path}/*"
    return None


#: Room for what wraps a capped payload: a multipart upload's boundaries, part
#: headers and form fields, or the JSON object around an imported document.
_ENVELOPE_ALLOWANCE_BYTES = 64 * 1024


def _body_limit_overrides(settings: Settings) -> tuple[tuple[str, int], ...]:
    """The routes whose bodies may be larger than ``OCTO_MAX_BODY_BYTES`` (#320).

    Two kinds. The uploads carry a cap their own contract already enforces
    further in, repeated here so this layer refuses nothing they would have
    accepted. The routes that take a target list or a scope have no such cap —
    nothing limits how many targets a scan may name — so they get
    ``OCTO_TARGET_LIST_MAX_BODY_BYTES``, set far above any list a scan is
    launched with: before this layer they had no limit at all, and a cap of
    one MiB turned a 45 000-domain launch from a 202 into a 413. ``max`` with
    the global cap, so raising ``OCTO_MAX_BODY_BYTES`` never makes one of these
    smaller than the rest.
    """
    floor = settings.max_body_bytes
    targets = max(floor, settings.target_list_max_body_bytes)
    return (
        # Newline-separated ``ranges``/``domains`` (StartScanRequest and the
        # schedule bodies), a maintenance window's ``scope_targets``, and a
        # tenant's whole scan scope — up to 1000 entries whose notes a client
        # escaping non-ASCII sends at six bytes a character.
        (r"^/api/jobs/?$", targets),
        (r"^/api/schedules(?:/[^/]+)?/?$", targets),
        (r"^/api/maintenance-windows(?:/[^/]+)?/?$", targets),
        (r"^/api/(?:v1/)?tenants/[^/]+/scan-scope/?$", targets),
        # Read from Content-Length by BodySizeLimitMiddleware as well, which
        # answers 411 there; repeated here so this layer does not cut them at
        # the global cap first.
        (r"^/api/(?:v1/)?endpoint/inventory/?$", max(floor, settings.endpoint_inventory_max_body_bytes)),
        (
            r"^/api/(?:v1/)?agent/jobs/[^/]+/results/?$",
            max(floor, settings.agent_results_max_body_bytes),
        ),
        # Multipart uploads whose file part is capped by the route or service.
        (
            r"^/api/wordlists/?$",
            max(floor, settings.wordlist_max_body_bytes + _ENVELOPE_ALLOWANCE_BYTES),
        ),
        (
            r"^/api/(?:v1/)?endpoint/agent/releases/?$",
            max(floor, endpoint_agent_mgmt.MAX_RELEASE_BYTES + _ENVELOPE_ALLOWANCE_BYTES),
        ),
        # A definition of up to MAX_BYTES *characters*, inside a JSON string:
        # a client that escapes non-ASCII (Python's json.dumps does by default)
        # sends a Cyrillic catalogue as six bytes per character.
        (
            r"^/api/compliance/frameworks/import/?$",
            max(floor, 6 * compliance_definitions.MAX_BYTES + _ENVELOPE_ALLOWANCE_BYTES),
        ),
        # The same, for an asset import (#350): a file of up to MAX_BYTES of
        # text, sent inside a JSON string.
        (
            r"^/api/(?:v1/)?assets/import/?$",
            max(floor, 6 * asset_import.MAX_BYTES + _ENVELOPE_ALLOWANCE_BYTES),
        ),
    )


def _check_flag(report: health_service.Readiness, name: str) -> bool | None:
    """One readiness check as ``HealthResponse``'s tri-state field.

    None means "not configured here", which is what the field meant before the
    checks became real: False would read as an outage of something this
    installation does not run.
    """
    reported = report.checks.get(name)
    return None if reported is None else reported == health_service.STATUS_OK


def _operation_id(route: APIRoute) -> str:
    """Stable operation ID (``<first tag>_<handler name>``).

    FastAPI's default embeds the URL shape and HTTP method, so renaming a path
    parameter would silently rename every generated SDK method.
    """
    if not route.tags:
        return route.name
    return re.sub(r"\W+", "_", f"{route.tags[0]}_{route.name}")


def _publish_v1_schema(app: FastAPI) -> None:
    """Describe every ``/api/...`` route a second time as ``/api/v1/...``.

    The legacy paths stay in the schema (their operation IDs get a ``_legacy``
    suffix so IDs remain unique); the generated SDK reads only the v1 copies.
    Paths that already exist under ``/api/v1`` are left alone.
    """
    build = app.openapi

    def openapi() -> dict:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = build()
        paths = schema["paths"]
        for path in list(paths):
            if not path.startswith("/api/") or path.startswith("/api/v1/"):
                continue
            versioned = "/api/v1/" + path[len("/api/") :]
            if versioned in paths:
                continue
            copy = copy_module.deepcopy(paths[path])
            for operation in paths[path].values():
                if isinstance(operation, dict) and "operationId" in operation:
                    operation["operationId"] += "_legacy"
            paths[versioned] = copy
        return schema

    app.openapi = openapi  # type: ignore[method-assign]


def create_app() -> FastAPI:
    settings = get_settings()
    # Before anything else: a retention floor the operator configured and the
    # platform cannot apply must stop the API, not be discovered by the first
    # tenant admin whose PUT it would have refused (#332).
    retention_policy.validate_configuration(settings)
    # Before the tenant store opens the first session: the engine is a lazy
    # singleton keyed by URL, so pool sizing that arrives after something has
    # already built it would apply to nobody (#335).
    db_engine.configure(settings)
    tenant_scope.configure(settings)
    tenants_service.load_tenants(settings)
    # Right after the first thing that proves the database is there: a replica
    # told to enforce tenant row security on a database that cannot — no role,
    # a table without its policy — refuses here, before it serves a request
    # that would either 500 or, worse, be answered as if it were enforced (#311).
    tenant_scope.verify_database(settings)
    # After the tenant store (it shares the session factory), and before any
    # router is mounted: a prod install with no console account refuses here
    # rather than serving a login form nobody can get through (#156).
    users_service.bootstrap(settings)
    # Same shape as the check above and for the same reason: only the database
    # can tell an installation that stores integration secrets — and so needs
    # OCTO_MASTER_KEY — from one that has none (#310).
    crypto_startup.bootstrap(settings)
    jobs_service.load_jobs(settings)
    agents_service.load_agents(settings)
    # What /metrics reads at scrape time: the fleet, the queue, the endpoint
    # devices and the opt-in per-tenant series (#334).
    metrics_sources.configure(settings)
    agent_deployer.configure(settings)
    scan_schedules.configure(settings)
    memberships_service.configure(settings)
    auth_audit.configure(settings)
    rate_limit.configure(settings)
    audit_service.configure(settings)
    licensing.configure(settings)
    rbac_service.configure(settings)
    service_tokens_service.configure(settings)
    scim_tokens_service.configure(settings)
    scim_service.configure(settings)
    endpoint_inventory_service.configure(settings)
    endpoint_agent_mgmt.configure(settings)
    webhooks_service.configure(settings)
    channels_service.configure(settings)
    wordlists_service.configure(settings)

    # Unmounted rather than authenticated when disabled (#319): FastAPI builds
    # the schema from the mounted routers, so the only way an installation can
    # be sure the map of its API is not served is for the routes not to exist.
    # The console catch-all must not turn that absence into index.html: /docs
    # and /redoc stay 404, same as /openapi.json.
    docs_enabled = settings.api_docs_enabled
    app = FastAPI(
        title="Shapoclyack API",
        version=__version__,
        description="HTTP API for Shapoclyack scan runs, jobs, remote agents, and RBAC-protected access.",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        generate_unique_id_function=_operation_id,
    )
    tracing_service.configure(app, settings)
    if settings.endpoint_inventory_enabled:
        # Runs before routing and body parsing: the cap is decided from the
        # request headers, never by buffering the payload first (S9). Added
        # before CORS so CORSMiddleware stays outside it and still annotates
        # the 413/411 responses this layer generates.
        app.add_middleware(
            BodySizeLimitMiddleware,
            max_bytes=settings.endpoint_inventory_max_body_bytes,
            paths=("/api/endpoint/inventory", "/api/v1/endpoint/inventory"),
        )
    # Same reasoning for the agent results upload (#222): the archive part is a
    # whole run directory, and the route buffered it in full before deciding
    # anything about it. Its own cap because the two contracts are different
    # sizes, and no endpoint-submission counter because those rejections are not
    # endpoint submissions.
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.agent_results_max_body_bytes,
        path_patterns=(r"^/api/(?:v1/)?agent/jobs/[^/]+/results/?$",),
        count_endpoint_submissions=False,
    )
    # The floor under every other route (#320), outside the two guards above so
    # that their 411 for a length-less body still answers first on their paths.
    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_bytes=settings.max_body_bytes,
        overrides=_body_limit_overrides(settings),
    )
    app.add_middleware(SecurityHeadersMiddleware, enable_hsts=settings.hsts_enabled)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Without this the console cannot read `X-Request-Id` off a cross-origin
        # response at all — a browser hides every response header that is not on
        # the CORS-safelist unless the server names it — and docs/operations.md
        # telling an operator to grep for "the id the console reported" would be
        # asking for an id nothing could report (#330).
        # ``Retry-After`` for the same reason: a 429 that cannot say when to
        # come back leaves the console guessing (#320).
        expose_headers=[REQUEST_ID_HEADER, "Retry-After", "X-Next-Cursor", "API-Version", "Deprecation", "Sunset", "Link"],
    )

    @app.middleware("http")
    async def _metrics_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        start = time.perf_counter()
        response = await call_next(request)
        duration = time.perf_counter() - start
        method, path = _http_metric_labels(request)
        metrics_service.HTTP_REQUESTS_TOTAL.labels(method, path, str(response.status_code)).inc()
        metrics_service.HTTP_REQUEST_DURATION_SECONDS.labels(method, path).observe(duration)
        return response

    # Installation-wide gauges (#311). Nothing here reads a table today, but a
    # collector that counts rows at scrape time counts every tenant's, and in
    # the undeclared scope every such read would fail — silently, as series
    # that stop appearing.
    @app.get(
        "/metrics",
        include_in_schema=False,
        dependencies=[Depends(tenant_scope.cross_tenant("installation-wide gauges"))],
    )
    def metrics_endpoint(request: Request) -> Response:
        # Open unless a token is configured: that is the Prometheus shape most
        # installations scrape with, and making the token mandatory would break
        # every existing ServiceMonitor on upgrade. Where it is set, the series
        # stop being readable by anyone who can reach the API — they name every
        # route, the queue depth and login outcomes (#319).
        expected = settings.metrics_token
        if expected and not _bearer_matches(request, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Metrics require a bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        body, content_type = metrics_service.render()
        return Response(content=body, media_type=content_type)

    @app.get("/livez", include_in_schema=False)
    def livez() -> dict[str, str]:
        # Deliberately dependency-free (#331): liveness answers "should the
        # kubelet restart this process", and restarting every replica is not how
        # an unreachable Postgres gets fixed — it is how a database outage
        # becomes a crash loop on top of itself. Readiness is the probe that is
        # allowed to know about dependencies.
        return {"status": "ok"}

    # The two probes count every tenant's unpublished backlog, which is the
    # installation's state and no tenant's (#311).
    probe_scope = [Depends(tenant_scope.cross_tenant("readiness counts every tenant's backlog"))]

    @app.get("/readyz", include_in_schema=False, dependencies=probe_scope)
    def readyz() -> JSONResponse:
        report = health_service.check_readiness(get_settings())
        # The status code and the body answer different questions: 503 means
        # "take this replica out of the Service", which only a blocking
        # dependency earns, while "degraded" means "something configured here
        # is not answering". A replica with ClickHouse down is 200 degraded —
        # serving, and saying what is wrong (#335).
        return JSONResponse(
            status_code=200 if report.ready else 503,
            content={
                "status": "ok" if report.healthy else "degraded",
                "checks": report.checks,
            },
        )

    @app.get(
        "/api/health", response_model=HealthResponse, tags=["health"], dependencies=probe_scope
    )
    def health() -> HealthResponse:
        settings = get_settings()
        # The same sweep /readyz runs, reported in this endpoint's older shape:
        # the status used to be the literal "ok" whatever the dependencies were
        # doing, which made it a check on the process being able to serialize a
        # response (#331). Still always 200 — callers parse the body, and both
        # container HEALTHCHECKs are wired to this path.
        report = health_service.check_readiness(settings)
        return HealthResponse(
            status="ok" if report.healthy else "degraded",
            version=__version__,
            nats=_check_flag(report, "nats"),
            clickhouse=_check_flag(report, "clickhouse"),
            checks=report.checks,
            ch_ingest=ch_ingest_worker.worker_stats(),
            # The login form has to know whether to offer an SSO button before
            # anyone is authenticated, and this endpoint is already public.
            sso=SsoStatus.model_validate(oidc_service.public_config(settings)),
        )

    # Routers are mounted once, under /api. ApiVersionMiddleware rewrites
    # /api/v1/* to /api/* before routing, so a second mount under /api/v1 would
    # be dead code; the v1 paths exist in the OpenAPI schema only (see below).
    def include_api_router(router):
        app.include_router(router, prefix="/api")

    include_api_router(auth_routes.router)
    include_api_router(local_operator_routes.router)
    include_api_router(operator_settings_routes.router)
    include_api_router(operator_evidence_routes.router)
    include_api_router(operator_actions_routes.router)
    include_api_router(operator_remediation_routes.router)
    include_api_router(operator_comparison_routes.router)
    include_api_router(operator_planner_routes.router)
    include_api_router(mcp_routes.router)
    include_api_router(runs_routes.router)
    include_api_router(jobs_routes.router)
    include_api_router(agents_routes.router)
    include_api_router(agent_certificates_routes.router)

    # Stable v1 schema aliases share the same handlers and dependencies. The
    # outer middleware canonicalizes requests before all existing path guards.
    include_api_router(assets_routes.router)
    include_api_router(asset_groups_routes.router)
    include_api_router(system_routes.router)
    include_api_router(licensing_routes.router)
    include_api_router(config_routes.router)
    include_api_router(schedules_routes.router)
    include_api_router(brand_watch_routes.router)
    # Three routers from one module (#352): the calendar as its own
    # collection, the per-tenant change freeze, and the provider's read-only
    # view of one customer's calendar.
    include_api_router(maintenance_routes.router)
    include_api_router(maintenance_routes.freeze_router)
    include_api_router(maintenance_routes.tenant_router)
    include_api_router(wordlists_routes.router)
    include_api_router(users_routes.router)
    include_api_router(mfa_routes.router)
    include_api_router(passkeys_routes.router)
    include_api_router(audit_routes.router)
    include_api_router(rbac_routes.router)
    include_api_router(rbac_routes.tenant_router)
    include_api_router(retention_routes.router)
    include_api_router(tenant_lifecycle_routes.router)
    if settings.service_tokens_enabled:
        include_api_router(service_tokens_routes.router)
    # SCIM 2.0 (#316): its own prefix, its own credential. The token
    # administration lives under /api/auth, out of every service token's reach.
    include_api_router(scim_tokens_routes.router)
    app.include_router(scim_routes.router, prefix="/scim/v2")
    include_api_router(vulnerabilities_routes.router)
    include_api_router(problems_routes.router)
    include_api_router(campaigns_routes.router)
    include_api_router(retro_match_routes.router)
    include_api_router(compliance_routes.router)
    include_api_router(adoption_routes.router)
    include_api_router(usage_routes.router)
    include_api_router(saved_views_routes.router)
    include_api_router(promoted_domains_routes.router)
    if settings.reports_enabled:
        include_api_router(reports_routes.router)
    if settings.webhooks_enabled:
        include_api_router(webhooks_routes.router)
    if settings.notification_channels_enabled:
        include_api_router(notification_channels_routes.router)
    if settings.endpoint_inventory_enabled:
        include_api_router(endpoint_inventory_routes.router)

    app.add_middleware(
        ApiVersionMiddleware,
        headers=deprecation_headers(settings.api_deprecated_at, settings.api_sunset_at),
    )

    _publish_v1_schema(app)

    web_dist = settings.web_dist
    if web_dist.is_dir() and (web_dist / "index.html").exists():
        next_static = web_dist / "_next"
        vite_assets = web_dist / "assets"
        # Next export uses `/_next/*` and also has an `/assets` app route — do not
        # mount Vite's `/assets` StaticFiles when serving a Next build.
        if next_static.is_dir():
            app.mount("/_next", StaticFiles(directory=next_static), name="next_static")
        elif vite_assets.is_dir():
            app.mount("/assets", StaticFiles(directory=vite_assets), name="assets")

        web_root = web_dist.resolve()

        def _contained_file(candidate: Path) -> Path | None:
            """Resolve ``candidate`` and keep it only if it stays under the web root.

            Same containment check as ``runs.resolve_artifact``: resolve, then
            require ``relative_to`` the root to succeed. ``full_path`` reaches the
            handler percent-decoded, so a ``%2e%2e%2f`` segment arrives here as a
            real ``..`` that no ASGI-level path normalization ever saw — and this
            route is unauthenticated, which made every file the API process can
            read, its environment included, readable to anyone
            (GHSA-cpcx-h7mr-24pc).
            """
            resolved = candidate.resolve()
            try:
                resolved.relative_to(web_root)
            except ValueError:
                return None
            return resolved if resolved.is_file() else None

        def _console_file(path: Path) -> FileResponse:
            """Serve a console file, pinning a script type for root JS.

            ``appearance-boot.js`` is not under the ``/_next`` mount, so it
            comes through this catch-all. ``guess_type`` is
            ``application/octet-stream`` on an image whose MIME database has
            no ``.js`` entry, and ``X-Content-Type-Options: nosniff`` then
            refuses to run the theme bootstrap. A path with no file still
            falls through to ``index.html`` below.
            """
            if path.suffix.lower() in {".js", ".mjs"}:
                return FileResponse(path, media_type="text/javascript")
            return FileResponse(path)

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa_fallback(full_path: str) -> FileResponse:
            # The shell is not an API response. This catch-all is registered
            # after the API routes, so only a path nothing else claimed lands
            # here; returning index.html made a missing endpoint look like 200.
            # Kept out of the schema for the same reason: a published
            # ``/{full_path}`` operation is an API that returns HTML.
            # ``scim`` and ``openapi.json`` are APIs too. A trailing slash or
            # an unknown child does not match their routes and used to fall
            # through to this shell.
            head = full_path.split("/", 1)[0]
            # The docs endpoints are APIs even while FastAPI leaves them
            # unmounted. They must not turn into a 200 HTML shell when the
            # console is present; that contradicts api_docs_enabled=False and
            # makes monitoring report a disabled schema as available.
            if head in {"api", "scim", "openapi.json", "docs", "redoc"}:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
            # Next `output: "export"` emits `runs.html` / `runs/view.html` (and optionally
            # directory `index.html`). Prefer explicit files before the SPA shell.
            if full_path:
                cleaned = full_path.rstrip("/")
                candidate = _contained_file(web_dist / cleaned)
                if candidate is not None:
                    return _console_file(candidate)
                html_candidate = _contained_file(web_dist / f"{cleaned}.html")
                if html_candidate is not None:
                    return _console_file(html_candidate)
                index_candidate = _contained_file(web_dist / cleaned / "index.html")
                if index_candidate is not None:
                    return _console_file(index_candidate)
            # An escaping path lands here, on the SPA shell, exactly like any
            # other unknown route: the client-side router owns 404 rendering.
            return _console_file(web_dist / "index.html")

    # Not middleware: an exception handler, and it has to be registered before
    # the stack below is built. ``install_request_id_middleware`` freezes the
    # handlers into ExceptionMiddleware. A NUL in a query value or a JSON
    # string reaches psycopg, which refuses it before the statement runs, and
    # the uncaught DataError was the 500 a scanner graded as a server error.
    # Any other data error still propagates and stays a 500.
    from sqlalchemy.exc import DataError

    @app.exception_handler(DataError)
    async def postgres_text_nul_is_a_bad_request(
        _request: Request, exc: DataError
    ) -> JSONResponse:
        if not _caused_by_a_nul_byte(exc):
            raise exc
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "a field contains a NUL byte"},
        )

    # Last, and deliberately not `add_middleware`: the correlation id has to be
    # bound before anything else can log — the body-size rejections that never
    # reach a route, the CORS preflight answers, and the 500 that Starlette's
    # own ServerErrorMiddleware writes from outside the user middleware stack
    # (#330). Nothing may add middleware after this point.
    install_request_id_middleware(app)
    return app


def _caused_by_a_nul_byte(exc: BaseException) -> bool:
    """True when ``exc`` or its cause is Postgres refusing a NUL in text."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if "cannot contain NUL" in str(current):
            return True
        current = current.__cause__
    return False


_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """Lazily build the module-level ``app`` singleton (PEP 562).

    Postgres is a hard dependency for create_app() (tenants_service.load_tenants
    fails fast without it — Phase 7). Building `app` eagerly at import time meant
    a bare `from api.app import create_app` — which every API test file does —
    executed create_app() as a side effect of importing the module, requiring a
    reachable Postgres just to collect tests that don't even touch tenants.
    Deferring construction to first access of the `app` attribute keeps
    `uvicorn.run("api.app:app", ...)` / `api.__main__` working identically
    (uvicorn imports the module then getattrs "app"), while plain imports and
    explicit create_app() calls (what tests already do) are unaffected.
    """
    if name == "app":
        global _app
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
