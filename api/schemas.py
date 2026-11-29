from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BaseModel, Field, ConfigDict, StrictInt, model_validator

# Single source of truth for the intent vocabulary: the resolver in
# api.services.scan_intents owns which intents exist and what each one does.
# Re-listing them here as a hand-written Literal is how the API ended up
# rejecting an intent the resolver, the UI and the docs all supported.
from api.services.scan_intents import ScanIntent

T = TypeVar("T")

#: The *built-in* roles a membership may name (#318). Spelled out rather than
#: derived from :data:`api.core.permissions.TENANT_ROLES` because a Pydantic
#: ``Literal`` needs literal values — ``tests/test_api_rbac_permissions.py``
#: asserts the two lists are the same set, which is what keeps this copy
#: honest. It no longer types a membership's ``role``: a tenant can define its
#: own roles, so :class:`MembershipInfo` carries a plain name, and a
#: ``Literal`` there answered 500 for the first member granted one. The
#: *global* role in ``users.role`` is still the three original names, so the
#: ``Literal`` on ``UserInfo`` and friends below is deliberately narrower.
TenantRoleName = Literal[
    "viewer",
    "operator",
    "admin",
    "auditor",
    "scan-operator",
    "scope-approver",
    "token-admin",
    "risk-approver",
]

#: The roles an *account* may hold in ``users.role`` (``admin`` meaning the
#: platform admin). Spelled out for the same reason as
#: :data:`TenantRoleName` above — a Pydantic ``Literal`` needs literal values —
#: and kept honest by the same test, which asserts it against
#: :data:`api.core.permissions.GLOBAL_ROLES`. Before that assertion existed the
#: constant and this Literal were two independent truths about one column, and
#: whoever added a fourth global role would have found only one of them.
GlobalRoleName = Literal["viewer", "operator", "admin"]


class Page(BaseModel, Generic[T]):
    """Uniform envelope for every paginated list endpoint (ROADMAP P3.2).

    ``offset``/``limit`` echo the request so a client never has to track what
    it asked for, ``total`` is the count *after* filtering, and ``has_more``
    saves the caller the ``offset + len(items) < total`` arithmetic.
    """

    items: list[T]
    total: int
    offset: int
    limit: int
    has_more: bool


class SsoProviderStatus(BaseModel):
    provider: Literal["oidc", "saml", "ldap"]
    login_url: str


class SsoStatus(BaseModel):
    """Which federated sign-in providers are configured. Unauthenticated.

    Only provider kinds and local login paths are public; issuer, directory and
    metadata URLs would disclose the customer's identity infrastructure (#317).
    """

    enabled: bool = False
    login_url: str = "/api/auth/oidc/login"
    providers: list[SsoProviderStatus] = Field(default_factory=list)
    # What password login is for on this installation (#315): "enabled",
    # "break-glass" or "disabled". A mode, never a list of accounts — the
    # console renders the form, a warning, or nothing at all from it.
    local_login: Literal["enabled", "break-glass", "disabled"] = "enabled"


class HealthResponse(BaseModel):
    # "ok" while every configured dependency answers, "degraded" otherwise
    # (#331). The endpoint still returns 200 either way — /readyz is the one
    # that answers with a status code, because that is what a probe reads.
    status: str = "ok"
    version: str
    service: str = "shapoclyack-api"
    nats: bool | None = None
    clickhouse: bool | None = None
    # Per-dependency outcome of the same sweep, carrying only what this
    # installation configured; Postgres is here and has no legacy field of its
    # own, which is how it went unchecked for so long.
    checks: dict[str, str] | None = None
    ch_ingest: dict[str, int] | None = None
    # Whether single sign-on is configured (Track E). Here rather than on
    # /api/system because the login form has to know before anyone is signed
    # in, and this is the endpoint that is already public.
    sso: SsoStatus | None = None


class RunSummary(BaseModel):
    run_id: str
    # Owning tenant (ROADMAP P0). Empty for a flat run whose marker is missing
    # or damaged; such runs are withheld from every tenant-scoped view (#311).
    tenant_id: str = ""
    profile: str | None = None
    started_at: str | None = None
    config: str | None = None
    alive_hosts: int | None = None
    open_host_port_pairs: int | None = None
    potential_vulnerabilities: int | None = None
    # Subset of `potential_vulnerabilities` the scanner itself could not
    # confirm — `exposure` observations and unverified `keyword_cve` hits (see
    # VulnerabilityItem.finding_class). Carried alongside the total so a reader
    # can tell a run with 40 confirmed CVEs from one with 40 keyword guesses;
    # None for runs written before the scanner recorded it.
    unconfirmed_findings: int | None = None
    vulnerable_hosts: int | None = None
    # External / internal / mixed, from the run's tenant.json marker (see
    # api.services.scan_surface). None for runs written before this shipped and
    # for scans of the server's default input files.
    surface: str | None = None
    has_diff: bool = False
    has_summary: bool = False
    # ``summary.pdf`` itself, not the JSON the scanner always writes. A PDF
    # that failed to render (and was skipped) must not advertise a download.
    has_pdf: bool = False
    path: str


class RunDetail(BaseModel):
    run_id: str
    tenant_id: str = "default"
    meta: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] | None = None
    diff: dict[str, Any] | None = None
    artifacts: list[str] = Field(default_factory=list)


class VulnerabilityItem(BaseModel):
    finding_evidence: dict[str, Any] | None = None
    host: str | None = None
    # The name the scan was aimed at, when the target was a domain. ``host``
    # stays the address that was reached; a reader of a domain scan needs both.
    hostname: str | None = None
    port: str | None = None
    finding_type: str | None = None
    detector_source: str | None = None
    template_id: str | None = None
    remediation: str | None = None
    cve: str | None = None
    cvss: float | None = None
    cvss4: float | None = None
    cvss4_vector: str | None = None
    cvss4_severity: str | None = None
    severity: str | None = None
    script_id: str | None = None
    country: str | None = None
    city: str | None = None
    country_iso: str | None = None
    # Scanner-supplied finding taxonomy: "version_cve" (confirmed banner/version
    # match), "keyword_cve" (unverified NVD keyword hit), "exposure" (reachable
    # service, no CVE), "tls". Absent for nuclei/NSE findings.
    finding_class: str | None = None
    confidence: int | None = None
    requires_confirmation: bool = False
    epss: float | None = None
    in_kev: bool = False
    # Prioritisation, computed per request by api.services.risk_scoring.
    contextual_score: float | None = None
    cisa_decision: str | None = None
    risk_explanation: str | None = None
    risk_assessment: dict[str, Any] | None = None
    asset_id: str | None = None
    asset_criticality: int | None = None
    scoring_model_version: str | None = None
    # NIST SP 800-30 assessment (scoring model nist-1). `risk_level` is the
    # verdict from Table I-2; `contextual_score` above stays a continuous 0-10
    # sort key so a table can order rows within a level.
    risk_level: str | None = None
    likelihood: str | None = None
    impact: str | None = None
    # Does exploit code exist, or is this only theoretical: attacked /
    # weaponized / proof_of_concept / unproven / theoretical / unknown.
    # "unknown" means no exploit-intelligence source is configured — which is
    # deliberately not the same answer as "theoretical".
    exploit_maturity: str | None = None
    # Named sources behind the maturity call, e.g. ["cisa-kev", "nuclei-match"],
    # so a reader can check the claim instead of trusting it.
    exploit_evidence: list[str] = Field(default_factory=list)
    # True when a working check fired against this host, rather than the level
    # being inferred from a list keyed by CVE.
    exploit_verified_on_host: bool = False
    # Host reachability for likelihood (#171). Not inferred from a public IP.
    network_exposure: str | None = None
    network_exposure_source: str | None = None
    # On-path CDN/WAF names from fingerprint.json on the same host:port (#173).
    # Empty means we did not observe one, not that the service is unprotected.
    cdn_waf: list[str] = Field(default_factory=list)
    compensating_control_source: str | None = None


class AliveHostItem(BaseModel):
    host: str
    hostname: str | None = None
    names: list[str] = Field(default_factory=list)
    country: str | None = None
    city: str | None = None
    country_iso: str | None = None
    # GeoIP coordinates, when the City database carried a location. This is the
    # *registered* position of the network — typically a city or country
    # centre, never the machine — and the Geo Map labels it as such. Null for a
    # Country-only database, a private address, or a run scanned before the
    # scanner recorded them; such hosts are plotted from `country_iso` if they
    # have one and listed as unlocated otherwise.
    latitude: float | None = None
    longitude: float | None = None
    os_name: str | None = None
    os_accuracy: int | None = None
    asn: str | None = None
    asn_org: str | None = None
    vulnerability_count: int = 0
    # P4.3: operator-set ownership from the asset registry. Never inferred
    # from a public IP or an ASN. ``ownership_source`` is operator | domain | none.
    owner_email: str | None = None
    business_unit: str | None = None
    asset_id: str | None = None
    registrable_domain: str | None = None
    ownership_source: str | None = None


class PortAggregateItem(BaseModel):
    port: str
    protocol: str | None = None
    host_count: int = 0
    vulnerability_count: int = 0
    hosts: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)


class AssetIdentifier(BaseModel):
    identifier_type: str
    identifier_value: str


class AssetIdentityLink(BaseModel):
    ip: str
    fqdn: str
    sources: list[str] = Field(default_factory=list)
    confidence: str
    shared: bool = False
    merged: bool = False


class AssetSummary(BaseModel):
    asset_id: str
    status: str
    first_seen: datetime
    last_seen: datetime
    # What to call this asset in a list. The domain name where it has one,
    # because that is what an operator recognises -- "www.example.com" says
    # which service is at risk, where "203.0.113.10" is a lookup they have to
    # perform themselves. Falls back to the IP, then to any identifier at all.
    primary_identifier: str | None = None
    # The two components behind the choice, so a console can show the name and
    # the address together without a second request.
    primary_fqdn: str | None = None
    primary_ip: str | None = None
    identifier_count: int = 0
    asset_criticality: int | None = None
    owner_email: str | None = None
    business_service: str | None = None
    environment: str | None = None
    exposure_level: str | None = None
    # Page-scoped rollup (#136): one query for the page, not one per row.
    open_findings: int = 0
    unassigned_findings: int = 0
    estate_risk: str | None = None


class AssetDetail(BaseModel):
    asset_id: str
    tenant_id: str
    status: str
    first_seen: datetime
    last_seen: datetime
    owner_email: str | None = None
    business_unit: str | None = None
    asset_criticality: int | None = None
    business_service: str | None = None
    environment: str | None = None
    data_classification: str | None = None
    exposure_level: str | None = None
    context_source: str | None = None
    identifiers: list[AssetIdentifier] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    # P4.2: named IP↔FQDN evidence. ``merged`` is false when shared hosting
    # forbade a collapse — two assets on purpose.
    identity_links: list[AssetIdentityLink] = Field(default_factory=list)
    # Open-finding rollup from the tracker — why this asset is risky (#146).
    risk: VulnerabilitySummary | None = None


class AssetContextEventInfo(BaseModel):
    id: int
    asset_id: str
    tenant_id: str
    occurred_at: str | None = None
    field: str
    old_value: str | None = None
    new_value: str | None = None
    actor: str | None = None
    source: str | None = None


class UpdateAssetRequest(BaseModel):
    owner_email: str | None = None
    business_unit: str | None = None
    asset_criticality: int | None = Field(default=None, ge=0, le=4)
    business_service: str | None = Field(default=None, max_length=200)
    environment: Literal["production", "staging", "development", "lab", "other"] | None = None
    data_classification: Literal["public", "internal", "confidential", "restricted"] | None = None
    # Operator-set posture, not a scan measurement (#171 is the network fact).
    exposure_level: Literal["internet", "partner", "internal", "unknown"] | None = None
    context_source: Literal["operator", "cmdb", "ad", "other"] | None = None
    # Manual decommission only — "active"/"stale" stay system-managed
    # (upsert_assets_from_run / mark_stale_assets), never operator-set.
    status: Literal["decommissioned"] | None = None


class StartScanRequest(BaseModel):
    mode: Literal["safe", "balanced", "fast", "test"] = "balanced"
    # Product-level work selection (see api.services.scan_intents). When set,
    # owns skip_nse / nuclei floor; speed profile stays in ``mode``.
    intent: ScanIntent | None = None
    delta: bool = False
    skip_nse: bool = False
    notify: bool = False
    export_defectdojo: bool = False
    run_id: str | None = None
    # MSSP tenant (Phase 2). Defaults to "default" when omitted.
    tenant_id: str | None = None
    # Newline-separated targets. Empty / omitted → server default input files.
    ranges: str | None = None
    domains: str | None = None
    ports: str | None = None
    ports_udp: str | None = None
    # The surface the operator declares this scan faces (see
    # api.services.scan_surface). Omitted, it is derived from the targets —
    # and stays None for a scan of the server's default input files, whose
    # contents the API never reads.
    surface: Literal["external", "internal", "mixed"] | None = None
    # A tenant-uploaded brute-force wordlist to run this scan with (Phase 8.2).
    # Local execution only: it enables ct.brute_force with the uploaded list.
    # Rejected in agent mode, where the scanner runs its own mounted config.
    wordlist_id: str | None = None
    # Which of the tenant's agent groups must execute this scan (#361). Omitted
    # is the pre-#361 meaning — any agent of the tenant — unless the approved
    # scan scope restricts these targets to a group, in which case the server
    # supplies it (one candidate) or refuses and asks (several). Never taken on
    # trust: it must name a group of the caller's own tenant and one the scope
    # permits for these targets.
    agent_group: str | None = Field(default=None, max_length=63)
    # Where this scan stands in its tenant's queue (#365): higher is handed out
    # first, ties by age. Omitted is 0, the FIFO every scan had before. Above
    # 0 needs ``scan.priority.raise``. Not part of the idempotency digest: a
    # retry that changed only its priority is the same scan, and the queued
    # job's priority can be moved with ``PUT /api/jobs/{id}/priority``.
    priority: int = Field(default=0, ge=-100, le=100)
    # Horizontal scale (FTT-PULSE-2026-052): split admitted ranges/domains into
    # N claimable jobs. Omitted → one job. When set, the API creates one job
    # per non-empty partition and returns shard 0; siblings share
    # ``scan_options.shard_group_id``.
    shard_count: int | None = Field(default=None, ge=2, le=64)
    # Stage2 enrichment queue (FTT-PULSE-2026-054): after this Stage1 job's run
    # publishes successfully, fan out claimable ``intent=enrichment`` jobs for
    # hosts observed in ``open_ports.txt``. Default off — inventory stays the
    # inventory SLO. Ignored (and refused by the enqueue guard) when the job
    # itself is already a Stage2 child.
    stage2_enrichment: bool = False


class JobPriorityRequest(BaseModel):
    """``PUT /api/jobs/{job_id}/priority`` (#365)."""

    priority: int = Field(ge=-100, le=100)


class TenantQueueLimits(BaseModel):
    """A tenant's scan queue ceilings (#365). ``null`` (or 0) is unlimited.

    Both are required on every PUT, like the quota, and ``null`` has to be
    spelled out: a ceiling dropped because a client forgot the field would be
    a silently lifted limit, so an omitted one is a 422.
    """

    max_concurrent_scans: int | None = Field(..., ge=0, le=10_000)
    max_queued_scans: int | None = Field(..., ge=0, le=10_000)


class TenantQueueLimitsInfo(TenantQueueLimits):
    tenant_id: str
    #: The installation-wide ceiling on waiting scans (OCTO_SCAN_QUEUE_MAX_DEPTH),
    #: ``null`` when unlimited — shown beside the tenant's own so a refusal
    #: the tenant did not cause is explicable.
    global_max_queued_scans: int | None = None


class JobInfo(BaseModel):
    job_id: str
    # `claimed` (an agent holds the job but has not reported starting) and
    # `cancelled` are ROADMAP P1.3 additions; `cancelling` is #360 — the stop
    # has been requested and the agent has not confirmed it yet. See
    # api/services/job_states.py.
    status: Literal[
        "queued", "claimed", "running", "cancelling", "succeeded", "failed", "cancelled"
    ]
    run_id: str | None = None
    mode: str
    command: list[str]
    started_at: str | None = None
    finished_at: str | None = None
    exit_code: int | None = None
    error: str | None = None
    requested_by: str
    target_counts: dict[str, int] | None = None
    execution: Literal["local", "agent"] = "local"
    assigned_agent_id: str | None = None
    tenant_id: str = "default"
    # Why the Phase 7 asset-registry upsert did not run for this job's run. The
    # upsert is best-effort and deliberately never fails the scan, so without
    # this the job reads as a clean success while the asset list stays empty --
    # with the reason only ever in the pod log, gone with the pod.
    asset_upsert_error: str | None = None
    # How many times this job has been handed to an executor (ROADMAP P1.4).
    # Above 1 means an earlier attempt's lease expired and the reaper put the
    # job back on the queue.
    attempts: int = 0
    # Persisted start options (intent, mode, delta, wordlist provenance, …).
    scan_options: dict[str, Any] | None = None
    # Mirror of scan_options["surface"], lifted to the top level so a job list
    # can be split into external and internal without every client learning the
    # shape of the options blob. None for jobs started before this shipped.
    surface: Literal["external", "internal", "mixed"] | None = None
    # Where that value came from: the operator declared it on the request, or
    # the server derived it from the targets. Risk scoring only treats the
    # declared kind as network-exposure evidence, so the two must not be
    # indistinguishable once stored. None alongside a null `surface`, and for
    # jobs started before this shipped.
    surface_source: Literal["operator", "derived"] | None = None
    # The agent group this job is addressed to (#361); None means any agent of
    # the tenant may claim it, which is every job started before this shipped.
    agent_group: str | None = None
    # Claim order within the tenant (#365): higher first, then oldest. 0 for
    # every job before that revision.
    priority: int = 0
    # True when, at the moment the scan was queued, that group had no active
    # agent with a recent heartbeat. The job is still accepted — an agent that
    # is restarting comes back — but a job nobody can claim must not look like
    # an ordinary queued one.
    agent_group_unavailable: bool = False
    # The same question for a job addressed to no group (#338 review): queued
    # for agent execution while the tenant has no active scanner agent with a
    # recent heartbeat. An agent claims only its own tenant's jobs, so this is
    # what an upgrade applied before the executor was enrolled, a tenant the
    # executor's key does not belong to, and an expired executor key all look
    # like. Answered on read, like the group flag.
    sensor_unavailable: bool = False


class RunPublicationInfo(BaseModel):
    """One accepted run the installation still owes its visible copy (#425).

    A row of ``run_publications``: the job succeeded, the upload is kept, and
    the store, the run directory, ``latest_run.json`` and the bus message are
    not all done yet. See ``api/services/run_publisher.py`` and the runbook in
    ``docs/operations.md``.
    """

    publication_id: str
    job_id: str
    run_id: str
    tenant_id: str
    status: Literal["pending", "dead"]
    # ``publishing``: an attempt is running and renewing its hold right now.
    # ``retrying``: owed, between attempts. ``dead``: an operator decides.
    state: Literal["publishing", "retrying", "dead"]
    # What an operator can usefully do: ``wait``, ``requeue`` once the cause is
    # fixed, ``rescan`` when no reachable disk holds the tree, ``discard`` when
    # the run is readable and only its analytical projection is lost.
    resolution: Literal["wait", "requeue", "rescan", "discard"]
    attempts: int
    max_attempts: int
    claims: int
    # Renewals of this row's hold that failed or came late (#426).
    lease_lapses: int = 0
    last_error: str | None = None
    # The whole tree reached the object store: the run is readable, and what
    # is owed is the pointer and the bus message.
    stored_at: str | None = None
    # Until when the accepting pod may still hold the extracted tree: a day
    # from the upload's acceptance, not from the last attempt.
    tree_kept_until: str | None = None
    next_attempt_at: str | None = None
    leased_until: str | None = None
    # A pending row nobody has touched for longer than its own retry and a
    # peer's adoption would take: on the HA overlay, a pod that is gone.
    silent: bool = False
    orphan_deadline_at: str | None = None
    # Requeue and discard are accepted now; else not before ``actionable_at``
    # (an attempt is still running) or not at all (the row is still pending).
    actionable: bool = False
    actionable_at: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    # A pod and paths on its disk — the runbook's manual load. Platform admin
    # only; ``None`` for everyone else.
    replica: str | None = None
    staging_path: str | None = None
    archive_path: str | None = None


class JobSurfaceCounts(BaseModel):
    """One surface's slice of the queue — see JobSummary."""

    running: int = 0
    queued: int = 0
    total: int = 0


class ScopeTargetInfo(BaseModel):
    """One target the approved scope lets this tenant scan."""

    kind: Literal["cidr", "domain"]
    value: str
    # Which launcher it belongs on; a name is always external evidence, as in
    # api.services.scan_surface.classify.
    surface: Literal["external", "internal"]


class ScopeTargetSkippedInfo(BaseModel):
    """An allow entry that yields no target, and why.

    ``wildcard`` — ``*`` or a ``/0``, an approval of anything rather than a list
    of things to scan; ``denied`` — every address or the name itself is under a
    deny entry; ``invalid`` — a stored value that no longer parses.
    """

    kind: Literal["cidr", "domain"]
    value: str
    reason: Literal["wildcard", "denied", "invalid"]


class ScopeTargetsInfo(BaseModel):
    """`GET /api/jobs/scope-targets`: the approved scope, as targets for a new scan.

    ``approved`` is false for a tenant with no scope at all, which starts no
    scan whatever the launcher is filled with.
    """

    approved: bool
    targets: list[ScopeTargetInfo] = Field(default_factory=list)
    skipped: list[ScopeTargetSkippedInfo] = Field(default_factory=list)


class JobSummary(BaseModel):
    """Queue depth for a scan console's header (`GET /api/jobs/summary`).

    `by_status` carries all seven lifecycle states, zero-filled, and
    `by_surface` all four buckets including `unknown`, so a console renders a
    stable set of tiles instead of one that appears as jobs happen to exist.
    `queued` is queued plus claimed: a job an agent has taken but not started is
    still waiting to be done. `running` is running plus cancelling: a scan
    being stopped is still occupying its agent until the agent says otherwise.
    """

    by_status: dict[str, int] = Field(default_factory=dict)
    running: int = 0
    queued: int = 0
    by_surface: dict[str, JobSurfaceCounts] = Field(default_factory=dict)
    generated_at: str


class AgentRegisterRequest(BaseModel):
    agent_id: str | None = None
    hostname: str = ""
    version: str = ""
    labels: dict[str, str] = Field(default_factory=dict)
    #: ``scanner`` (the default, and what every agent predating #358 is) or
    #: ``endpoint``. Two different programs register here — the scanning agent
    #: that claims jobs, and the Lariska endpoint agent that only submits
    #: inventory — and the platform used to compare an endpoint agent's version
    #: against the scanner's and call it permanently outdated.
    #:
    #: The build's target triple is not here: it travels on the heartbeat,
    #: which is where an upgrade decision is made, and as the ``agent.platform``
    #: label, which is where the fleet view reads it. Storing a third copy
    #: would be a third thing that can disagree.
    agent_kind: Literal["scanner", "endpoint"] = "scanner"
    # What this build of the agent can honour (#362) — today only
    # ``scan_policy``, meaning it applies the rate ceilings and the port
    # avoid-list the claim response carries. Declared at registration as well
    # as on the heartbeat because a freshly started agent claims before its
    # first heartbeat, and an empty list there would cost it the job. An agent
    # predating this sends nothing and is treated as unable, which is what it
    # is: the policy is enforced by the executor, so believing an old worker
    # would mean a ceiling that reads as enforced and is not.
    #
    # ``None`` rather than ``[]`` for the default, here and on the heartbeat
    # below, because the service has to tell "this request says nothing about
    # capabilities" from "this build has none of them" and the two used to
    # arrive as the same bytes. Omitted keeps what is stored — an agent that
    # declares them only on the heartbeat must not lose them by restarting —
    # and a list, empty included, replaces it: a worker rolled back to a build
    # without ``scan_policy`` says so honestly, and reading that as silence
    # would leave the API handing it policy-carrying jobs it scans at whatever
    # its local config says.
    capabilities: list[str] | None = None
    # Lariska's deployed wire protocol uses this boolean rather than a list.
    signed_updates: bool | None = None
    #: The sensor's ed25519 public key for signing run archives (#366): base64
    #: of the raw 32 bytes. Pinned on the first registration that sends one; a
    #: different key later is refused (see ``result_key_fingerprint`` in the
    #: answer) until an operator resets it.
    result_signing_key: str | None = Field(default=None, max_length=128)


class AgentHeartbeatRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    status: Literal["idle", "busy", "error"] = "idle"
    #: Target triple, as on registration. Repeated here so an agent that was
    #: upgraded onto a different build is looked up correctly without having to
    #: re-register first.
    platform: str | None = Field(default=None, max_length=64)
    #: The management revision this agent has already applied (#358). The API
    #: answers with the current one either way; this is what lets the agent
    #: tell "nothing has changed" from "I have not applied this yet" without
    #: re-applying and re-logging a policy on every beat.
    applied_config_revision: int | None = None
    current_job_id: str | None = None
    detail: str | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)
    #: Omitted keeps the stored list, a list replaces it — see
    #: ``AgentRegisterRequest.capabilities``.
    capabilities: list[str] | None = None
    signed_updates: bool | None = None
    package_kind: Literal["deb", "rpm", "msi", "pkg"] | None = None


class AgentInfo(BaseModel):
    agent_id: str
    #: Fingerprint of the result-signing key pinned for this sensor (#366), or
    #: None. A sensor compares it with its own key's fingerprint to learn that
    #: its registration was refused as a key change.
    result_key_fingerprint: str | None = None
    hostname: str = ""
    version: str = ""
    #: ``scanner`` or ``endpoint`` (#358). The fields below that talk about
    #: versions and upgrades describe the scanning agent's release line, and
    #: are left empty for an endpoint agent rather than filled with an answer
    #: from the wrong program.
    agent_kind: Literal["scanner", "endpoint"] = "scanner"
    labels: dict[str, str] = Field(default_factory=dict)
    status: Literal["idle", "busy", "error", "stale"] = "idle"
    current_job_id: str | None = None
    detail: str | None = None
    registered_at: str | None = None
    last_seen_at: str | None = None
    online: bool = False
    tenant_id: str = "default"
    metrics: dict[str, Any] = Field(default_factory=dict)
    capabilities: list[str] = Field(default_factory=list)
    inventory_schema_version: int = 2
    is_outdated: bool = False
    latest_version: str = ""
    upgrade_requested: bool = False
    # OCTO_AGENT_MIN_VERSION and whether this agent falls below it (#363).
    # ``upgrade_requested`` is an operator's wish; ``upgrade_required`` is the
    # installation's floor, and it is what makes job claims answer 426.
    min_version: str = ""
    upgrade_required: bool = False
    upgrade_message: str | None = None
    # The operator's verdict on this agent, separate from ``status`` above,
    # which is what the agent reports about itself (#308). ``lifecycle_message``
    # is the same sentence the agent meets on a refused claim, carried on the
    # heartbeat response so it lands in the agent's own journal.
    lifecycle_status: Literal["active", "disabled", "quarantined"] = "active"
    lifecycle_reason: str | None = None
    lifecycle_message: str | None = None
    # Which agent group an operator put this agent in (#361). None is "in no
    # group": it claims only the jobs addressed to none. Never set from the
    # agent's own ``labels`` — see api/services/agent_groups.py.
    agent_group: str | None = None
    # How many *other* agents registered with the same provisioning key — the
    # blast radius of ``DELETE …?revoke_key=true``, which stops every one of
    # them (#308). Counted only on the single-agent read, which is where the
    # delete is confirmed; the fleet list leaves it at 0.
    other_agents_on_key: int = 0


class AgentGroupInfo(BaseModel):
    """One agent group of a tenant (#361).

    ``name`` is the identifier: the job's ``agent_group``, the agent's, and the
    scope entry's restriction all carry it, which is why there is no rename.
    ``agent_count`` is how many agents are currently in it — a restriction to
    an empty group is a restriction to nobody, and that is worth seeing before
    it is approved rather than after a scan sits in the queue.
    """

    group_id: str
    tenant_id: str
    name: str
    description: str = ""
    created_at: str | None = None
    created_by: str | None = None
    agent_count: int = 0


class CreateAgentGroupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=63)
    description: str = Field(default="", max_length=500)


class SetAgentGroupRequest(BaseModel):
    """Put one agent into a group, or take it out of every group with null.

    A route of its own rather than a field on ``PATCH /api/agents/{id}``: the
    null that clears the membership has to be tellable from "not mentioned",
    and this is also the authority ``agent.group.manage`` gates, which the
    lifecycle patch does not.
    """

    group: str | None = Field(default=None, max_length=63)


class AgentHeartbeatResponse(AgentInfo):
    """What the API answers a heartbeat with — the agent, plus one instruction.

    The heartbeat response is the only channel that reaches an agent while it
    is scanning, so it is where a cancellation has to travel (#360): everything
    else in the agent protocol is the agent asking for work or reporting on it.
    A field rather than a status code, and repeated on every heartbeat until
    the agent confirms, because one lost response must not lose the stop.

    Extends :class:`AgentInfo` rather than wrapping it so an agent (or a test)
    written against the previous response keeps reading the same document.
    """

    #: The job named in ``current_job_id`` has been cancelled: stop the scan
    #: and upload whatever it produced with ``cancelled=true``. False for every
    #: other case, including a heartbeat naming a job this agent does not hold.
    cancel_requested: bool = False

    #: Endpoint agents only (#358): the settings an operator has decided for
    #: this agent, and the revision they are at. Absent for scanning agents and
    #: for an installation that has set no policy, which is the difference
    #: between "run these" and "nobody has said" — an empty object would read
    #: as an instruction to reset every knob to its default.
    managed_settings: dict[str, Any] | None = None
    managed_revision: int | None = None
    #: The build this agent should move to, if it is not already on it: the
    #: version, its sha256, and the path to fetch it from. Absent unless an
    #: operator named a version *and* a matching build is stored, so an agent
    #: is never told to upgrade to something it cannot get.
    managed_update: dict[str, Any] | None = None
    #: Why a requested upgrade is not being offered — no build for this
    #: platform, or an agent that reports no platform at all. Carried so the
    #: condition is visible in the agent's own log rather than only to whoever
    #: reads the policy.
    managed_update_blocked: str | None = None


class UpdateAgentStatusRequest(BaseModel):
    """Move one agent between lifecycle states (#308).

    ``reason`` is optional but is what the refused agent is told and what the
    next operator reads, so the console asks for it.
    """

    status: Literal["active", "disabled", "quarantined"]
    reason: str = Field(default="", max_length=512)


class AgentFleetSummary(BaseModel):
    total_agents: int = 0
    online_agents: int = 0
    # Online agents that could claim a scan: scanner kind (an endpoint agent is
    # refused scan jobs) and active (a quarantined or disabled one is refused
    # too). What the console's "no sensor online" banners are drawn from (#338).
    scan_ready_agents: int = 0
    busy_agents: int = 0
    stale_agents: int = 0
    error_agents: int = 0
    outdated_agents: int = 0
    latest_version: str = ""
    min_version: str = ""
    by_tenant: dict[str, int] = Field(default_factory=dict)
    # Client certificates (#309): the installation's OCTO_AGENT_MTLS_MODE, how
    # many agents hold a live certificate — what an operator watches before
    # switching to ``required`` — and how many need a renewal soon, or missed
    # it. ``expiring`` uses OCTO_AGENT_MTLS_EXPIRY_WARN_DAYS.
    client_cert_mode: Literal["off", "optional", "required"] = "off"
    client_cert_agents: int = 0
    client_certs_expiring: int = 0
    client_certs_expired: int = 0
    # Agents an operator's revocation locked out of enrolling by token alone,
    # waiting for a reset; and agents refused in the last day for presenting
    # no certificate while holding a live one — another host has their token.
    # ``client_cert_locked_agents`` names the locked ones (the first 50 by id):
    # the reset works by id, and a deleted agent is listed nowhere else.
    client_cert_locked: int = 0
    client_cert_locked_agents: list[str] = Field(default_factory=list)
    client_cert_conflicts: int = 0


class AgentCertificateRequest(BaseModel):
    """A sensor's (or endpoint agent's) CSR, for ``POST /api/agent/certificate`` (#309).

    Only the public key is used; subject and SANs are decided by the server
    from the token. 16 KiB is several times an RSA-4096 CSR.
    """

    csr: str = Field(min_length=1, max_length=16 * 1024)
    #: Which SPIFFE path segment the certificate gets (``sensor`` or
    #: ``agent``) for an agent not on record yet: under ``required`` an
    #: endpoint agent must enrol *before* it can register. Ignored once the
    #: agent is on record — its registered kind wins. Binding does not depend
    #: on it either way.
    agent_kind: Literal["scanner", "endpoint"] | None = None


class AgentCertificateResponse(BaseModel):
    certificate: str
    #: The issuing CA, so the agent can present a chain and an operator can
    #: see which CA its ingress has to trust.
    ca_certificate: str
    fingerprint_sha256: str
    serial: str
    spiffe_id: str
    not_before: str
    not_after: str
    #: When the agent should renew: two thirds of the lifetime.
    renew_after: str


class AgentClientCertInfo(BaseModel):
    cert_id: str
    agent_id: str
    tenant_id: str
    fingerprint_sha256: str
    serial: str = ""
    subject: str = ""
    source: Literal["csr", "pinned", "observed", "tombstone"]
    state: Literal["valid", "expiring", "expired", "revoked"]
    not_before: str | None = None
    not_after: str | None = None
    created_at: str | None = None
    created_by: str = ""
    revoked_at: str | None = None
    revoked_by: str | None = None
    revoked_reason: str | None = None


class PinAgentCertificateRequest(BaseModel):
    """Bind a certificate the platform did not issue to one agent, by fingerprint."""

    certificate: str = Field(min_length=1, max_length=16 * 1024)


class RevokeAgentCertificatesRequest(BaseModel):
    """Exactly one of ``fingerprint``, ``serial`` or ``all``.

    ``all`` revokes every certificate of the agent — what a lost or copied
    host calls for. Any revocation also locks the agent out of enrolling (or
    calling) without a certificate until ``reset-enrolment``.
    """

    fingerprint: str | None = Field(default=None, max_length=128)
    serial: str | None = Field(default=None, max_length=128)
    all: bool = False
    reason: str = Field(default="", max_length=512)


class ResetAgentCertEnrolmentRequest(BaseModel):
    """Why the agent may enrol from scratch again (the audit row carries it)."""

    reason: str = Field(default="", max_length=512)


# A hostname, an IPv4 literal, or a bracketed IPv6 literal — never a value
# that starts with ``-``, which ``ssh`` would take for an option.
_SSH_HOST_PATTERN = r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\]-]*$"
# POSIX-portable account names, again never leading with ``-``.
_SSH_USERNAME_PATTERN = r"^[A-Za-z0-9_][A-Za-z0-9._-]*$"


class AgentDeploySSHRequest(BaseModel):
    # ``host`` and ``username`` are concatenated into the ``user@host``
    # argument of ``ssh``/``ssh-keyscan``. A value beginning with ``-`` is read
    # by both as an option rather than a destination, and ``-oProxyCommand=…``
    # is then executed by ``/bin/sh`` inside the API process — before the host
    # key is ever compared, so a refused target is no obstacle. The character
    # sets below are what a destination can legitimately be made of; the argv
    # builders additionally pass ``--`` so neither barrier is the only one.
    host: str = Field(min_length=1, max_length=255, pattern=_SSH_HOST_PATTERN)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(
        min_length=1, max_length=64, default="root", pattern=_SSH_USERNAME_PATTERN
    )
    password: str | None = None
    private_key: str | None = None
    tenant_id: str = "default"
    agent_id: str | None = None
    install_dir: str = "/opt/shapoclyack-agent"
    use_docker: bool = False
    # The target's SSH host key fingerprint (SHA256:…), as the operator read it
    # off the target itself. Required the first time this tenant deploys to a
    # host and pinned on success; afterwards the pin is what is checked and
    # this field is ignored. Without it the deployment is refused rather than
    # trusting whatever key answers (#232).
    expected_host_key: str | None = Field(default=None, max_length=200)


class AgentSSHHostKeyProbeRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255, pattern=_SSH_HOST_PATTERN)
    port: int = Field(default=22, ge=1, le=65535)


class AgentSSHHostKeyInfo(BaseModel):
    """A target's SSH host key as the API currently sees it.

    ``pinned`` says whether this is the tenant's stored key or one just read
    off the wire — an unpinned fingerprint is a claim by whoever answered, and
    the operator is expected to check it against the host before trusting it.
    """

    host: str
    port: int
    key_type: str
    fingerprint: str
    pinned: bool = False
    pinned_at: str | None = None


class AgentDeployStatusResponse(BaseModel):
    deploy_id: str
    status: Literal["queued", "connecting", "installing", "verifying", "completed", "failed"] = "queued"
    stage: str = "Initializing"
    progress_percent: int = 0
    logs: list[str] = Field(default_factory=list)
    agent_id: str | None = None
    error: str | None = None
    started_at: str | None = None
    completed_at: str | None = None


class AgentDeploymentSnippetResponse(BaseModel):
    tenant_id: str
    # Null on the read-only GET: the snippets then carry a placeholder the
    # caller must replace. Only the minting POST returns plaintext, once.
    provisioning_key: str | None = None
    key_minted: bool = False
    server_url: str
    systemd_oneliner: str
    docker_run: str
    docker_compose: str
    # Holds no key: the Deployment reads it from a Secret, which the command
    # below creates. Only the command carries the key (or the placeholder).
    kubernetes_yaml: str
    kubernetes_secret_command: str


class CreateAgentDeploymentKeyRequest(BaseModel):
    label: str = Field(default="", max_length=200)


class SensorBundleInfo(BaseModel):
    """``GET /api/agent/bundle`` (#363): the signed sensor bundle, as transport.

    ``manifest`` is the exact bytes the release key signed, base64-encoded, and
    ``signature`` is cosign's base64 signature over them. The sensor verifies
    the pair against the key pinned in its own package and then reads
    ``version``, ``sha256`` and ``size`` from the *manifest*; the copies here
    are for the operator reading the response, and a sensor refuses a bundle
    whose ``version`` disagrees with the signed one.
    """

    version: str
    archive: str
    sha256: str
    size: int
    manifest: str
    signature: str
    # OCTO_AGENT_MIN_VERSION, so a sensor refuses to install a bundle that the
    # claim route would answer 426 to. Only ever raises the sensor's floor.
    min_version: str | None = None
    download_path: str = "/api/agent/bundle/download"


class AgentClaimResponse(BaseModel):
    job_id: str
    run_id: str
    mode: str
    delta: bool = False
    skip_nse: bool = False
    notify: bool = False
    export_defectdojo: bool = False
    inputs: dict[str, str] = Field(default_factory=dict)
    tenant_id: str = "default"
    # The pace this scan must keep (#362) travels in ``inputs`` as
    # ``scan_policy.json``, beside the targets and the approved scope, rather
    # than as a field of its own: it is a document the worker hands to the
    # scanner unread, exactly like the scope (#244), and it must reach only the
    # agent the API has just bound the job to — never the broadcast NATS offer
    # (#361).
    # Fencing token for this hand-out (ROADMAP P1.4/P1.5). Echo it back on the
    # results upload; the API rejects an upload carrying a stale attempt, which
    # is how a late result from a lease that already expired is kept from
    # overwriting the run of the attempt that replaced it.
    attempt: int = 1


class CreateScheduleRequest(BaseModel):
    tenant_id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    cron: str | None = None
    interval_seconds: int | None = None
    mode: Literal["safe", "balanced", "fast", "test"] = "balanced"
    intent: ScanIntent | None = None
    delta: bool = True
    skip_nse: bool = False
    notify: bool = False
    export_defectdojo: bool = False
    ranges: str | None = None
    domains: str | None = None
    ports: str | None = None
    ports_udp: str | None = None
    surface: Literal["external", "internal", "mixed"] | None = None
    # Which agent group every dispatch of this schedule is addressed to (#361).
    # Checked against the tenant's groups when the schedule is written, and
    # against the approved scope again when it fires.
    agent_group: str | None = Field(default=None, max_length=63)


class UpdateScheduleRequest(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    cron: str | None = None
    interval_seconds: int | None = None
    mode: Literal["safe", "balanced", "fast", "test"] | None = None
    intent: ScanIntent | None = None
    delta: bool | None = None
    skip_nse: bool | None = None
    notify: bool | None = None
    export_defectdojo: bool | None = None
    ranges: str | None = None
    domains: str | None = None
    ports: str | None = None
    ports_udp: str | None = None
    surface: Literal["external", "internal", "mixed"] | None = None
    agent_group: str | None = Field(default=None, max_length=63)


class ScheduleInfo(BaseModel):
    schedule_id: str
    tenant_id: str
    name: str
    enabled: bool
    cron: str | None = None
    interval_seconds: int | None = None
    scan_options: dict[str, Any]
    targets: dict[str, Any]
    next_run_at: str | None = None
    last_run_at: str | None = None
    last_job_id: str | None = None
    created_at: str | None = None
    created_by: str | None = None


class MaintenanceWindowBase(BaseModel):
    """The writable half of a maintenance window (#352).

    ``dtstart_local`` is a naive ISO date-time — wall clock in ``timezone``,
    never UTC — so it is a plain string here rather than a ``datetime``: a
    pydantic ``datetime`` would happily accept an offset and the service has to
    refuse one (see ``api/services/maintenance.py``).
    """

    name: str = Field(min_length=1, max_length=128)
    kind: Literal["blackout", "allowed"] = "blackout"
    enabled: bool = True
    timezone: str = Field(default="UTC", max_length=64)
    rrule: str = Field(min_length=1, max_length=500)
    dtstart_local: str = Field(min_length=1, max_length=32)
    duration_minutes: int = Field(default=60, ge=1)
    scope_kind: Literal["tenant", "asset_group"] = "tenant"
    asset_group: str | None = Field(default=None, max_length=128)
    scope_targets: list[str] = Field(default_factory=list)
    note: str = Field(default="", max_length=500)


class CreateMaintenanceWindowRequest(MaintenanceWindowBase):
    tenant_id: str | None = None


class UpdateMaintenanceWindowRequest(BaseModel):
    """Every field optional: an unset one is left as stored."""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    kind: Literal["blackout", "allowed"] | None = None
    enabled: bool | None = None
    timezone: str | None = Field(default=None, max_length=64)
    rrule: str | None = Field(default=None, min_length=1, max_length=500)
    dtstart_local: str | None = Field(default=None, min_length=1, max_length=32)
    duration_minutes: int | None = Field(default=None, ge=1)
    scope_kind: Literal["tenant", "asset_group"] | None = None
    asset_group: str | None = Field(default=None, max_length=128)
    scope_targets: list[str] | None = None
    note: str | None = Field(default=None, max_length=500)


class MaintenanceWindowInfo(MaintenanceWindowBase):
    window_id: str
    tenant_id: str
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None
    updated_by: str | None = None
    # Only in the calendar view: whether this window is open right now and
    # when it next opens. Absent from a plain create/update response, which
    # answers "what is stored", not "what is happening".
    open_now: bool | None = None
    open_until: str | None = None
    next_start_at: str | None = None


class MaintenanceAdmission(BaseModel):
    """Why a scan would be refused right now, and when that lifts."""

    allowed: bool
    reason: str = ""
    detail: str = ""
    window_id: str = ""
    window_name: str = ""
    retry_at: str | None = None


class ChangeFreezeRequest(BaseModel):
    change_freeze: bool
    note: str = Field(default="", max_length=500)


class ChangeFreezeInfo(BaseModel):
    tenant_id: str
    change_freeze: bool
    change_freeze_note: str = ""
    change_freeze_at: str | None = None
    change_freeze_by: str | None = None


class MaintenanceCalendarInfo(ChangeFreezeInfo):
    """The tenant's whole calendar plus the verdict it produces right now —
    one request for the banner the console shows above its schedules."""

    admission: MaintenanceAdmission
    windows: list[MaintenanceWindowInfo]


class CreateWebhookRequest(BaseModel):
    """New outbound webhook subscription (ROADMAP Phase 10.3)."""

    tenant_id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048)
    # Empty/omitted = every asset event kind.
    event_kinds: list[str] | None = None
    # Applies to the kinds that carry a severity (new_cve); others are
    # delivered regardless.
    min_severity: Literal["low", "medium", "high", "critical"] | None = None
    # Omitted = a signing secret is generated and returned once.
    secret: str | None = Field(default=None, max_length=512)
    headers: dict[str, str] | None = None
    enabled: bool = True
    # webhook (default HMAC POST) | jira | servicenow | defectdojo | github | gitlab
    transport: Literal["webhook", "jira", "servicenow", "defectdojo", "github", "gitlab"] | None = None
    transport_config: dict[str, Any] | None = None


class UpdateWebhookRequest(BaseModel):
    name: str | None = None
    url: str | None = None
    enabled: bool | None = None
    event_kinds: list[str] | None = None
    min_severity: Literal["low", "medium", "high", "critical"] | None = None
    # The only way to rotate a ticket transport's credential: ``rotate-secret``
    # mints a random HMAC key, which is exactly what a tracker API token must
    # not be. Write-only — the response never echoes it back, because the
    # caller is the one who supplied it. An empty string clears signing.
    secret: str | None = Field(default=None, max_length=512)
    headers: dict[str, str] | None = None
    transport: Literal["webhook", "jira", "servicenow", "defectdojo", "github", "gitlab"] | None = None
    transport_config: dict[str, Any] | None = None


class WebhookInfo(BaseModel):
    subscription_id: str
    tenant_id: str
    name: str
    url: str
    enabled: bool
    event_kinds: list[str]
    min_severity: str | None = None
    has_secret: bool = False
    headers: dict[str, str] = Field(default_factory=dict)
    transport: str = "webhook"
    transport_config: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None
    last_delivery_at: str | None = None
    last_status: str | None = None
    # Present only in the response that created or rotated it — the value is
    # write-only afterwards.
    secret: str | None = None


#: Adapter kinds a notification channel can be (#351). Mirrors
#: ``api/services/integrations/channel_transports.py::KINDS`` — the service is
#: the authority and validates again, this is what the OpenAPI schema shows.
ChannelKind = Literal["slack", "msteams", "mattermost", "email", "defectdojo"]


class CreateNotificationChannelRequest(BaseModel):
    """Where one tenant's finished runs are announced (#351)."""

    tenant_id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    kind: ChannelKind
    # The target system's non-secret base URL. DefectDojo only: for a chat kind
    # the incoming-webhook URL is the credential and belongs in ``secret``,
    # which is the column that is encrypted at rest.
    endpoint: str | None = Field(default=None, max_length=2048)
    # Write-only, and never echoed back — unlike a webhook signing secret this
    # is a credential the operator already holds, so there is nothing to show.
    secret: str | None = Field(default=None, max_length=2048)
    # Adapter knobs: ``to`` for email, ``product_name`` and friends for
    # DefectDojo, ``channel`` for Mattermost.
    config: dict[str, Any] | None = None
    min_severity: Literal["low", "medium", "high", "critical"] | None = None
    enabled: bool = True


class UpdateNotificationChannelRequest(BaseModel):
    """``kind`` is absent on purpose: it decides what every other field means."""

    name: str | None = None
    enabled: bool | None = None
    endpoint: str | None = None
    secret: str | None = Field(default=None, max_length=2048)
    config: dict[str, Any] | None = None
    min_severity: Literal["low", "medium", "high", "critical"] | None = None


class NotificationChannelInfo(BaseModel):
    channel_id: str
    tenant_id: str
    name: str
    kind: str
    enabled: bool
    min_severity: str
    endpoint: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    has_secret: bool = False
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None
    last_send_at: str | None = None
    last_status: str | None = None


class WebhookDeliveryInfo(BaseModel):
    """One delivery attempt chain: queue entry, DLQ row and audit record."""

    delivery_id: str
    tenant_id: str
    subscription_id: str
    event_id: str
    event_kind: str
    status: str
    attempts: int
    next_attempt_at: str | None = None
    last_status_code: int | None = None
    last_error: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    delivered_at: str | None = None


class WordlistInfo(BaseModel):
    """A tenant-uploaded brute-force wordlist — metadata only, never the body."""

    wordlist_id: str
    tenant_id: str
    name: str
    kind: str
    line_count: int
    sha256: str
    created_at: str | None = None
    created_by: str | None = None


class AgentCompleteRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    exit_code: int = 0
    run_id: str | None = None
    error: str | None = None


class MembershipInfo(BaseModel):
    """One user's access to one tenant (ROADMAP P0).

    ``role`` is a built-in tenant role or one the tenant defined (#318).
    """

    username: str
    tenant_id: str
    role: str
    created_at: str | None = None
    created_by: str | None = None
    #: ``local`` (a person's grant) or ``idp`` (the identity provider's, which
    #: an IdP-authoritative resync may change or remove; #316).
    source: Literal["local", "idp"] = "local"


class GrantMembershipRequest(BaseModel):
    #: A built-in tenant role or a role this tenant defined; the service
    #: decides which names exist here, per tenant.
    role: str = Field(default="viewer", min_length=1, max_length=64)


class PermissionInfo(BaseModel):
    """One named authority a role can carry (#318).

    ``tenant_grantable`` is whether a tenant-defined role may hold it: false
    for ``config.write`` and the ``platform.*`` authorities, which only the
    platform admin has.
    """

    permission_key: str
    description: str = ""
    tenant_grantable: bool = False


class RoleInfo(BaseModel):
    """One role and what it may do (#318).

    ``tenant_id`` is None for a built-in role — every tenant has it — and set
    for one a tenant defined for itself. ``rank`` is the coarse read/write
    level the older gates compare against: 1 reads, 2 writes, 3 administers.
    """

    role_id: str
    tenant_id: str | None = None
    description: str = ""
    builtin: bool = False
    rank: int = 1
    permissions: list[str] = Field(default_factory=list)
    #: How many of the tenant's members hold it — what somebody about to edit
    #: or delete a role reads first. 0 when no tenant was resolved.
    member_count: int = 0
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None
    updated_by: str | None = None


class CreateRoleRequest(BaseModel):
    """Define a tenant role (#318): a name, a rank and an explicit permission set."""

    role_id: str = Field(min_length=2, max_length=48)
    description: str = Field(default="", max_length=200)
    rank: int = Field(default=1, ge=1, le=3)
    permissions: list[str] = Field(default_factory=list, max_length=64)


class UpdateRoleRequest(BaseModel):
    """Change a tenant role. Every field is optional; absent ones stay.

    ``role_id`` renames it, and its members move with it.
    """

    role_id: str | None = Field(default=None, min_length=2, max_length=48)
    description: str | None = Field(default=None, max_length=200)
    rank: int | None = Field(default=None, ge=1, le=3)
    permissions: list[str] | None = Field(default=None, max_length=64)


class DeleteRoleResult(BaseModel):
    """What a delete did: the role gone, and where its members went."""

    role_id: str
    reassigned_to: str | None = None
    memberships_reassigned: int = 0


class AuthEventInfo(BaseModel):
    """One recorded access decision (#157, #226, #241).

    ``outcome`` is ``success``, ``failure`` (credentials checked and
    rejected), ``locked`` (refused by the rate limiter before they were
    checked), ``denied`` (an authenticated principal refused an action, e.g. a
    scan outside the tenant's approved scope, or a deployment target outside
    it) or ``trust_change`` (an admin set or removed an SSH host-key pin, which
    is neither an attempt nor a refusal). ``reason`` is NULL on success.
    ``detail`` names the subject of a non-login decision and is NULL for login
    attempts, whose subject is the username/IP pair; ``client_ip`` is empty for
    the decisions taken in the service layer, which have no request to read it
    from.
    """

    id: int
    occurred_at: str | None = None
    username: str
    client_ip: str
    outcome: Literal["success", "failure", "locked", "denied", "trust_change"]
    reason: str | None = None
    detail: str | None = None


class AuditEventInfo(BaseModel):
    """One recorded administrative change (#327).

    ``action`` is ``resource.verb`` (``user.create``, ``membership.revoke``,
    ``scan_scope.replace``); ``actor_type`` says what kind of principal made
    it, since a service token and the account that minted it can share a name.
    ``tenant_id`` is NULL for a platform-level act — creating a console
    account, editing the installation-wide scanner config — and set for
    anything done inside a tenant.

    ``before``/``after`` are the resource either side of the change, with every
    credential-looking field replaced by ``[redacted]`` before storage: a
    creation has no ``before``, a deletion no ``after``.
    """

    id: int
    occurred_at: str | None = None
    tenant_id: str | None = None
    actor: str
    actor_type: Literal["user", "service_token", "agent", "system"]
    action: str
    resource_type: str
    resource_id: str
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    client_ip: str = ""
    user_agent: str = ""
    request_id: str | None = None


class UserInfo(BaseModel):
    """A console account (#156). Carries no password material by construction."""

    username: str
    role: GlobalRoleName
    disabled: bool = False
    # False for an account backfilled by migration 0013 from an orphan
    # membership: it exists and can be granted tenants, but cannot log in until
    # an admin sets a password.
    has_password: bool = True
    created_at: str | None = None
    updated_at: str | None = None
    disabled_at: str | None = None
    password_changed_at: str | None = None
    created_by: str | None = None
    # Federated identity (Track E). The issuer and subject themselves are never
    # returned: they name the customer's IdP and the person inside it, and no
    # console screen has a use for either.
    email: str | None = None
    email_verified: bool = False
    sso_linked: bool = False
    # Tenant ids this account holds an explicit membership row in, sorted.
    # Empty means "no membership row", never "no access": a platform admin
    # acts in every tenant without one, and a user with none is confined to
    # the default tenant (see api/services/memberships.py).
    tenants: list[str] = Field(default_factory=list)
    is_platform_admin: bool = False
    # Set on the tombstone a data-subject erasure leaves (#332): the username
    # is kept as a pseudonym, and the account refuses every change.
    erased_at: str | None = None


class UserErasureResult(BaseModel):
    """What ``POST /api/users/{username}/erase`` removed (#332).

    ``removed`` is counts and flags only — never the erased values, which is
    also all the audit row records.
    """

    username: str
    erased_at: str | None = None
    already_erased: bool = False
    removed: dict[str, Any] | None = None


class SetUserEmailRequest(BaseModel):
    """Set an account's address, and whether this platform treats it as verified.

    ``verified`` is an administrative assertion, which is the point: it is what
    makes the account eligible to be linked to an SSO identity by address, so
    the decision belongs to someone with the authority to grant access rather
    than to the identity provider alone.
    """

    email: str | None = Field(default=None, max_length=320)
    verified: bool = False


# A TOTP code is six digits; a recovery code is ten characters in two groups.
# Both are bounded here so a megabyte of "code" never reaches the verifier, and
# both stay strings — a code with a leading zero is not the integer 12345.
_MFA_CODE = Field(default=None, max_length=16)
_RECOVERY_CODE = Field(default=None, max_length=32)


class MfaRequirementReason(BaseModel):
    """One place the MFA requirement of an account comes from (#504).

    ``tenant_id`` is None for the global role (``users.role``, or the global
    ``admin``'s authority everywhere). ``permissions`` are the ones of the
    policy this role carries — empty when it was named by role alone.
    ``phishing_resistant`` is whether this one asks for a security key.
    """

    tenant_id: str | None = None
    role: str
    permissions: list[str] = Field(default_factory=list)
    phishing_resistant: bool = False


class MfaStatus(BaseModel):
    """What the console's security page shows about one account (#315).

    Carries no secret, no code and no hash: everything here is safe to render,
    to log and to cache. ``setup_pending`` is an enrolment that was started and
    never confirmed, which the console offers to resume rather than restart.
    """

    username: str
    enabled: bool = False
    enabled_at: str | None = None
    setup_pending: bool = False
    recovery_codes_remaining: int = 0
    # Whether the policy covers this account — by its global role, or by what
    # it holds in any tenant (#504). The console uses it to say "your
    # organisation requires this" rather than "optional", and
    # ``required_because`` to say why.
    required: bool = False
    required_because: list[MfaRequirementReason] = Field(default_factory=list)
    stepup_minutes: int = 15
    # Whether ``POST /api/auth/mfa/totp/confirm`` will ask for the password.
    # False for an account that has none (SSO-provisioned).
    password_required: bool = True
    # WebAuthn (#315). ``webauthn_available`` is whether this installation has
    # a relying party configured at all; ``webauthn_credentials`` how many keys
    # the account holds. The last two are the policy as it applies to this
    # account's role: a key is required to sign in fully, and/or to step up.
    webauthn_available: bool = False
    webauthn_credentials: int = 0
    phishing_resistant_required: bool = False
    stepup_phishing_resistant: bool = False


class WebAuthnAssertion(BaseModel):
    """A WebAuthn ceremony's answer: the challenge it answers and the credential.

    ``credential`` is the browser's ``PublicKeyCredential`` in its JSON form
    (``id``, ``rawId``, ``response``, ``type``, base64url throughout) — the
    shape ``PublicKeyCredential.toJSON()`` produces. It is passed to the
    verification library as-is; nothing here interprets it.
    """

    challenge_id: str = Field(min_length=1, max_length=64)
    credential: dict[str, Any]


class WebAuthnOptionsRequest(BaseModel):
    """Ask for assertion options: with the login's challenge token, or signed in."""

    mfa_token: str | None = Field(default=None, max_length=4096)


class WebAuthnOptionsResponse(BaseModel):
    """Options for ``navigator.credentials.create()`` / ``.get()``.

    ``public_key`` is the WebAuthn options object in its JSON form — binary
    fields base64url-encoded — for ``PublicKeyCredential.parse*OptionsFromJSON``
    or an equivalent decoder. ``challenge_id`` goes back with the response.
    """

    challenge_id: str
    public_key: dict[str, Any]


class WebAuthnRegisterRequest(WebAuthnAssertion):
    """The authenticator's attestation, and what its owner wants to call it."""

    name: str = Field(default="", max_length=64)


class WebAuthnCredentialInfo(BaseModel):
    """One registered key, as the inventory shows it. Carries nothing secret."""

    id: str
    name: str
    credential_id: str
    aaguid: str = ""
    transports: list[str] = Field(default_factory=list)
    backed_up: bool = False
    device_type: str = ""
    created_at: str | None = None
    last_used_at: str | None = None


class MfaSetupResponse(BaseModel):
    """The enrolment secret, once. Nothing re-reads it: confirm or start again.

    Both forms are returned because both are used: the URI is what an
    authenticator imports, and the bare secret is what somebody types into an
    app that will not scan. The console renders the URI itself and makes no
    external request to do it — a QR service would be handed every admin's TOTP
    secret.
    """

    secret: str
    otpauth_uri: str
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30


class MfaConfirmRequest(BaseModel):
    """A code from the new authenticator, and the account's own password.

    The password is optional in the schema and required by the service for any
    account that has one: an SSO-provisioned identity has no password to
    present, and refusing it here would leave exactly the accounts most likely
    to be admins unable to enrol.
    """

    code: str = Field(min_length=1, max_length=16)
    password: str | None = Field(default=None, max_length=256)


class MfaRecoveryCodesResponse(BaseModel):
    """The ten one-time codes, in the only response that will ever carry them."""

    recovery_codes: list[str] = Field(default_factory=list)


class MfaVerifyRequest(BaseModel):
    """One second factor, plus the challenge token when this is a login.

    ``mfa_token`` is the short-lived receipt ``POST /api/auth/login`` returned;
    omitting it means the caller already holds a session and is re-proving the
    factor for step-up. Exactly one of ``code``, ``recovery_code`` and
    ``webauthn`` is expected — the route refuses a request carrying none. The
    last is a security-key assertion answering a challenge from
    ``POST /api/auth/mfa/webauthn/authenticate/options``.
    """

    mfa_token: str | None = Field(default=None, max_length=4096)
    code: str | None = _MFA_CODE
    recovery_code: str | None = _RECOVERY_CODE
    webauthn: WebAuthnAssertion | None = None


class MfaDisableRequest(BaseModel):
    """Turn one's own second factor off: the password **and** a live factor."""

    password: str = Field(min_length=1, max_length=256)
    code: str | None = _MFA_CODE
    recovery_code: str | None = _RECOVERY_CODE


class OidcLoginResponse(BaseModel):
    """The provider URL to send the browser to, for a client that redirects itself."""

    authorization_url: str
    state: str
    expires_in: int


class ServiceTokenInfo(BaseModel):
    """An issued service token. ``token`` is present only in the create response."""

    token_id: str
    tenant_id: str
    name: str
    token_prefix: str
    allowed_cidrs: list[str] = Field(default_factory=list)
    rotated_from_id: str | None = None
    rotation_expires_at: str | None = None
    expiry_notice_days: int = 7
    scopes: list[str] = Field(default_factory=list)
    role: Literal["viewer", "operator", "admin"] = "viewer"
    status: Literal["active", "expired", "revoked"] = "active"
    created_by: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    last_used_at: str | None = None
    revoked_at: str | None = None
    # One-time plaintext, exactly like ProvisioningKeyInfo.key: set on create
    # and never again, because only a hash is stored.
    token: str | None = None


class CreateServiceTokenRequest(BaseModel):
    """Issue a service token for one tenant.

    ``scopes`` is required and has no default: a token created with none by
    accident would otherwise be the most powerful credential in the
    installation. ``role`` is the ceiling the scopes narrow, and defaults to
    the lowest one.
    """

    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(min_length=1, max_length=64)
    role: Literal["viewer", "operator", "admin"] = "viewer"
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    allowed_cidrs: list[str] = Field(default_factory=list, max_length=64)
    expiry_notice_days: int = Field(default=7, ge=0, le=3650)


class RotateServiceTokenRequest(BaseModel):
    grace_seconds: int = Field(default=3600, ge=0, le=604800)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class ScimTokenInfo(BaseModel):
    """An issued SCIM token (#316). ``token`` is present only in the create response."""

    token_id: str
    name: str
    token_prefix: str
    tenant_ids: list[str] = Field(default_factory=list)
    all_tenants: bool = False
    grant_platform_admin: bool = False
    status: Literal["active", "expired", "revoked"] = "active"
    created_by: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    last_used_at: str | None = None
    revoked_at: str | None = None
    token: str | None = None


class CreateScimTokenRequest(BaseModel):
    """Issue a SCIM provisioning token (#316).

    ``tenant_ids`` and ``all_tenants`` are exclusive and one is required;
    ``grant_platform_admin`` needs ``all_tenants`` and is the only way a group
    mapped to the global ``admin`` role takes effect through SCIM.
    """

    name: str = Field(min_length=1, max_length=128)
    tenant_ids: list[str] = Field(default_factory=list, max_length=256)
    all_tenants: bool = False
    grant_platform_admin: bool = False
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


# 12 characters is a floor rather than a policy, and 72 bytes is bcrypt's own
# limit — beyond it the tail of what the operator typed is silently ignored,
# which would make a longer password decorative rather than stronger.
_PASSWORD = Field(min_length=12, max_length=72)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = _PASSWORD
    role: GlobalRoleName = "viewer"
    # Stored unverified. Marking an address verified is the administrative
    # assertion that makes an account linkable to an SSO identity by email,
    # and it stays its own deliberate call: PUT /users/{username}/email.
    email: str | None = Field(default=None, max_length=320)


class SetUserPasswordRequest(BaseModel):
    password: str = _PASSWORD


class SetUserRoleRequest(BaseModel):
    role: GlobalRoleName


class SetUserDisabledRequest(BaseModel):
    disabled: bool


class ChangeOwnPasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = _PASSWORD


#: Every status a tenant row can hold (#325; ``tenants.STATUSES``).
TenantStatus = Literal["active", "suspended", "pending_deletion", "deleting"]


class TenantInfo(BaseModel):
    tenant_id: str
    name: str
    #: ``suspended`` is the word for a tenant every gate refuses, and it is
    #: canonical: it is what :func:`api.services.tenants.require_active`
    #: refuses with, what ``POST /api/tenants/{id}/suspend`` sets, and what the
    #: docs call it. It is deliberately *not* ``disabled`` — that word is already
    #: an account (``PUT /api/users/{u}/disabled``) and an agent
    #: (``lifecycle_status``), and a third meaning on a third object is how a
    #: reader ends up guessing. ``pending_deletion`` and ``deleting`` (#325) are
    #: refused the same way. The literal is narrow on purpose: this model
    #: serialises rows read straight out of ``tenants.status``, so anything
    #: written there that is not named here is a 500 on the tenant switcher
    #: rather than a refusal — which is exactly how the mismatch was found.
    status: TenantStatus = "active"
    created_at: str | None = None


class CreateTenantRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    tenant_id: str | None = Field(default=None, max_length=64)


class CreateProvisioningKeyRequest(BaseModel):
    label: str = Field(default="", max_length=128)


class ProvisioningKeyInfo(BaseModel):
    key_id: str
    tenant_id: str
    label: str = ""
    created_at: str | None = None
    revoked_at: str | None = None
    last_used_at: str | None = None
    # ``None`` means the key never expires — the state of every key minted
    # before #308 and of every key minted with OCTO_PROVISIONING_KEY_TTL_DAYS=0.
    # ``expires_soon`` is derived on read, and is false once the key is already
    # expired or revoked: "soon" is a warning, and neither of those is a
    # warning any more.
    expires_at: str | None = None
    expires_soon: bool = False
    # Present only on create (one-time plaintext).
    key: str | None = None


class ScanScopeEntry(BaseModel):
    """One allow/deny entry of a tenant's approved scanning scope (#226).

    ``value`` is a CIDR (``kind="cidr"``), a domain suffix covering itself and
    its subdomains (``kind="domain"``), or the literal ``*`` for either kind,
    which is the explicit any-value wildcard.
    """

    effect: Literal["allow", "deny"]
    kind: Literal["cidr", "domain"]
    value: str = Field(min_length=1, max_length=255)
    note: str = Field(default="", max_length=500)
    # On an allow entry: the agent groups entitled to scan what it approves
    # (#361). Empty — what every entry written before this shipped carries —
    # permits any agent of the tenant. Refused on a deny entry, which refuses
    # everybody and cannot express an exception.
    agent_groups: list[str] = Field(default_factory=list, max_length=32)


class ScanScopeEntryInfo(ScanScopeEntry):
    """A stored entry, with the approval it was written under."""

    id: int
    tenant_id: str
    approved_by: str = ""
    approved_at: str | None = None


class ReplaceScanScopeRequest(BaseModel):
    """The scope a tenant should have after this request — the whole of it.

    A replacement rather than a patch: a scope is evaluated as a set (deny
    beats allow), so applying a narrowing entry by entry would leave a window
    in which a half-applied set is the one being enforced. An empty list is
    accepted and means "this tenant scans nothing".
    """

    entries: list[ScanScopeEntry] = Field(default_factory=list, max_length=1000)


class ScanPolicyRequest(BaseModel):
    """How hard this tenant may be scanned, as an operator writes it (#362).

    Every ceiling is optional and ``null`` means "nothing of this tenant's
    own" — which is not the same as unlimited, because ``profile`` carries a
    floor the stored values can only make stricter. ``fragile`` is the OT/ICS
    profile: it forces the ``safe`` speed profile, a minimum pace, one host at
    a time, no service probing, and the fieldbus avoid-list in
    ``api/services/scan_policy.py``. Writing ``profile="fragile"`` with
    ``max_discover_rate=10000`` therefore stores 10000 and scans at 100.
    """

    profile: Literal["standard", "fragile"] = "standard"
    # Refuse every speed profile but ``safe``. Implied by ``fragile``; on its
    # own for a tenant that is merely noise-sensitive.
    safe_only: bool = False
    max_discover_rate: int | None = Field(default=None, ge=1, le=100_000)
    max_port_rate: int | None = Field(default=None, ge=1, le=100_000)
    max_host_concurrency: int | None = Field(default=None, ge=1, le=64)
    # Packets per second aimed at one host, which is what a fragile device
    # notices — the two rates above are budgets for a whole batch.
    per_host_rate: int | None = Field(default=None, ge=1, le=100_000)
    # Ports this tenant's scans must never touch, TCP and UDP alike. Unioned
    # with the profile's list, never replacing it.
    avoid_ports: list[int] = Field(default_factory=list, max_length=128)
    note: str = Field(default="", max_length=500)


class ScanPolicyInfo(ScanPolicyRequest):
    """A stored policy, who wrote it, and what it actually resolves to.

    ``effective`` is the document the scans are held to and the one handed to
    the executor: the stored row with the profile floor folded in. It is
    returned beside the stored values rather than instead of them so an
    operator can see that the 10000 they typed is being enforced as 100, which
    is a question the console has to be able to answer without the reader
    knowing the floor table by heart.
    """

    tenant_id: str
    updated_at: str | None = None
    updated_by: str | None = None
    effective: dict[str, Any] = Field(default_factory=dict)
    #: How many jobs that were already queued this write caught and tightened
    #: (PUT only; always 0 on a read). A scan admitted last night and still
    #: waiting for a worker is held to the policy written this morning, and
    #: this is where the operator sees that it happened — and how many scans
    #: to look at if the answer should have been "cancel them instead".
    retightened_queued_jobs: int = 0


class AgentTokenRequest(BaseModel):
    provisioning_key: str = Field(min_length=8, max_length=256)
    agent_id: str | None = Field(default=None, max_length=128)


class AgentTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    tenant_id: str
    key_id: str
    agent_id: str | None = None
    expires_in: int


class AuthExchangeRequest(BaseModel):
    """Body for ``POST /api/v1/auth/exchange``."""

    provisioning_key: str = Field(min_length=8, max_length=256)
    agent_id: str | None = Field(default=None, max_length=128)


class AuthExchangeResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    tenant_id: str
    agent_id: str
    key_id: str | None = None
    expires_in: int


class ToolVersion(BaseModel):
    name: str
    version: str | None = None
    error: str | None = None
    # A tool a scan can run without; also set for every tool on a pod that
    # dispatches scans to sensors instead of running them.
    optional: bool = False


class EnrichmentDb(BaseModel):
    name: str
    present: bool
    path: str
    size_bytes: int | None = None
    modified_at: datetime | None = None
    age_days: float | None = None
    stale: bool = False
    # Provenance recorded when the data was fetched (#246). Age alone cannot
    # tell a freshly-pulled corpus from a committed baseline that no fetch has
    # ever managed to replace. All optional: an image built before the manifest
    # existed, or a volume with no manifest on it, reports None for each.
    source: str | None = None
    # "fetch" (this dataset was refreshed), "seed" (whatever the image shipped),
    # "stale" (a refresh was attempted and failed), "bundle" (installed from an
    # offline bundle, #339), or "missing".
    origin: str | None = None
    # The date the feed itself stamped on the data, not the file's mtime.
    updated: str | None = None
    entries: int | None = None
    # The build's verdict on whether this file is a corpus or a placeholder,
    # against the per-dataset floor in scripts/enrichment_manifest.py. Needed
    # because "present, fresh mtime, non-zero entries" describes both a real
    # feed and the committed advisory seed a fresh offline install ships.
    usable: bool | None = None
    # With origin "bundle": what the connected side called the dataset when it
    # built the bundle (fetch / seed / stale). A feed that was down there is
    # stale here too; origin "bundle" alone would hide it (#339).
    source_origin: str | None = None


class ScanConfigSummary(BaseModel):
    profiles: list[str]
    # service_probe.backend (always "pulse" now); optional for older responses.
    service_backend: str | None = None
    stages: dict[str, bool]


class LicenseFeaturesStatus(BaseModel):
    lariska: bool = False
    brand_watch: bool = False


class LicenseStatusResponse(BaseModel):
    """Installation product-license posture (ADR 0007).

    Returned by ``GET/POST /api/license`` and embedded (same shape) on
    ``GET /api/system`` so the console can disable Start Scan when
    ``new_scans_allowed`` is false.
    """

    installed: bool
    active: bool = False
    enforcement_enabled: bool
    product_active: bool
    new_scans_allowed: bool
    features: LicenseFeaturesStatus
    license_id: str | None = None
    customer_name: str | None = None
    valid_from: str | None = None
    expires_at: str | None = None
    issued_at: str | None = None
    note: str | None = None
    reason: str | None = None


class RuntimeInfo(BaseModel):
    allow_scan_start: bool
    job_execution_mode: str
    nats_enabled: bool
    clickhouse_enabled: bool
    postgres_enabled: bool
    ch_ingest_enabled: bool
    asset_stale_days: int
    endpoint_inventory_enabled: bool = True
    endpoint_stale_hours: int = 48
    # Job leases (ROADMAP P1.4): how long an unattended job survives before the
    # reaper acts, and how many hand-outs it gets first.
    job_lease_seconds: int = 300
    job_max_attempts: int = 3
    job_reaper_enabled: bool = True
    # Login brute-force protection (#157). Without a trusted proxy configured
    # behind an ingress, every attempt is attributed to the ingress address and
    # the whole installation shares one limiter key.
    login_rate_limit_enabled: bool = True
    login_rate_limit_max_failures: int = 5
    login_rate_limit_window_seconds: int = 900
    trusted_proxies_configured: bool = False


class InventoryCounts(BaseModel):
    tenants: int | None = None
    agents_total: int | None = None
    agents_online: int | None = None


class EndpointInventoryStatus(BaseModel):
    """Endpoint-inventory footprint and retention posture (Agent_plan.md S9)."""

    enabled: bool
    devices_total: int | None = None
    devices_stale: int | None = None
    stale_hours: int
    retention_enabled: bool
    snapshot_retention_days: int
    change_retention_days: int
    retention_interval_seconds: int
    retention_last_run_at: str | None = None


class EnrichmentBundle(BaseModel):
    """The offline enrichment bundle last installed on this installation (#339).

    Absent (``null``) on an installation that refreshes its feeds online. The
    dates are the bundle's: when it was built on the connected side and when it
    was loaded here; each dataset's own data date is its ``updated`` in
    ``enrichment``."""

    bundle_id: str
    schema_version: int | None = None
    built_at: str | None = None
    installed_at: str | None = None
    datasets: list[str] = Field(default_factory=list)


class SystemStatus(BaseModel):
    """Read-only snapshot of the running installation (Web UI System page).
    Contains no secrets — only booleans/counts derived from settings."""

    app_version: str
    tools: list[ToolVersion]
    enrichment: list[EnrichmentDb]
    enrichment_bundle: EnrichmentBundle | None = None
    scan_config: ScanConfigSummary
    runtime: RuntimeInfo
    inventory: InventoryCounts
    endpoint_inventory: EndpointInventoryStatus
    license: LicenseStatusResponse | None = None


class ConfigResponse(BaseModel):
    """Editable scanner-config settings for the configurator (dot-path keyed)."""

    editable_paths: list[str]
    defaults: dict[str, Any]
    effective: dict[str, Any]
    overrides: dict[str, Any]


class ConfigUpdateRequest(BaseModel):
    """Flat dot-path → value overrides (only whitelisted paths are accepted)."""

    overrides: dict[str, Any] = Field(default_factory=dict)


class EndpointSoftwareItem(BaseModel):
    """One installed-software record within an inventory snapshot (Lariska agent)."""

    name: str = Field(min_length=1, max_length=512)
    version: str | None = Field(default=None, max_length=128)
    publisher: str | None = Field(default=None, max_length=256)
    architecture: str | None = Field(default=None, max_length=32)
    # Every source the Lariska collector can report. ``pip``/``npm``/``java``
    # come from its runtime collectors (#358): the agent has emitted them since
    # it grew those, and this literal refusing them rejected the *whole*
    # snapshot with 422 — one Node install made a host invisible rather than
    # partially inventoried. Widening is backward compatible (the column is
    # plain text) and does not make them matchable: anything outside
    # ``_SOURCE_FLAVORS`` matches as ``non_distro_source``.
    source: Literal[
        "apt",
        "dpkg",
        "rpm",
        "winreg",
        "msi",
        "brew",
        "pip",
        "npm",
        "java",
        "kb",
        "other",
        "pacman",
        "mac_bundle",
    ] = "other"
    install_location: str | None = Field(default=None, max_length=1024)

    product_identity: str | None = Field(default=None, max_length=1024)
    installation_identity: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    package_id: str | None = Field(default=None, max_length=1024)
    scope: Literal["system", "user", "runtime", "container"] | None = None
    install_instance_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class EndpointSourceState(BaseModel):
    source: Literal[
        "apt",
        "dpkg",
        "rpm",
        "winreg",
        "msi",
        "brew",
        "pip",
        "npm",
        "java",
        "kb",
        "other",
        "pacman",
        "mac_bundle",
    ]
    status: Literal["complete", "partial", "failed", "not_applicable"]
    collected_at: str
    last_complete_at: str | None = None
    collector_version: str = Field(min_length=1, max_length=64)
    diagnostic_code: str | None = Field(
        default=None, max_length=128, pattern=r"^[a-z0-9_]+$"
    )


class EndpointIdentifierIn(BaseModel):
    """Agent-hashed platform identifier. The API never sees or stores a raw
    machine identifier (MAC/serial/etc.) — only the hash the agent computed."""

    identifier_type: Literal["mac_hash", "serial_hash", "bios_uuid_hash", "tpm_ek_hash"]
    value_hash: str = Field(min_length=8, max_length=128)


class EndpointInventorySnapshotRequest(BaseModel):
    """Body for ``POST /api/endpoint/inventory`` (mixed-fleet schemas v1/v2)."""

    schema_version: Literal[1, 2]
    snapshot_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    collected_at: str
    hostname: str = Field(min_length=1, max_length=255)
    os_family: str | None = Field(default=None, max_length=64)
    os_name: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    os_arch: str | None = Field(default=None, max_length=32)
    agent_version: str = Field(min_length=1, max_length=64)
    labels: dict[str, str] = Field(default_factory=dict)
    identifiers: list[EndpointIdentifierIn] = Field(default_factory=list)
    software: list[EndpointSoftwareItem] = Field(default_factory=list)
    collector_warnings: list[str] = Field(default_factory=list)
    sources: list[EndpointSourceState] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def validate_inventory_schema(self):
        if self.schema_version == 1:
            if self.sources or any(
                item.installation_identity for item in self.software
            ):
                raise ValueError(
                    "schema v1 must not carry v2 source or installation identities"
                )
            return self
        sources = {state.source for state in self.sources}
        if len(sources) != len(self.sources):
            raise ValueError("duplicate source status")
        for item in self.software:
            if not all(
                (
                    item.product_identity,
                    item.installation_identity,
                    item.scope,
                    item.install_instance_id,
                )
            ):
                raise ValueError(
                    "schema v2 requires product and installation identities, scope, and instance"
                )
            if item.source not in sources:
                raise ValueError("schema v2 software source has no collection status")
            if item.install_location is not None:
                raise ValueError("schema v2 does not accept raw install locations")
        return self


class EndpointInventoryResponse(BaseModel):
    snapshot_id: str
    status: Literal["accepted"] = "accepted"
    device_id: str
    asset_id: str | None = None
    reconciliation_status: str = "linked"
    software_count: int
    changes: dict[str, int] = Field(default_factory=lambda: {"installed": 0, "removed": 0, "updated": 0})


class EndpointDeviceInfo(BaseModel):
    device_id: str
    tenant_id: str
    agent_id: str
    asset_id: str | None = None
    hostname: str
    os_family: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_arch: str | None = None
    agent_version: str
    labels: dict[str, str] = Field(default_factory=dict)
    reconciliation_status: str
    # Derived from last_inventory_at against OCTO_ENDPOINT_STALE_HOURS (S9) —
    # "active" | "stale". Never stored, so a threshold change applies at once.
    status: str = "stale"
    first_seen: str | None = None
    last_seen: str | None = None
    last_inventory_at: str | None = None
    latest_snapshot_id: str | None = None
    sources: list[EndpointSourceState] = Field(default_factory=list)


class EndpointSnapshotSummary(BaseModel):
    snapshot_id: str
    device_id: str
    schema_version: int
    collected_at: str | None = None
    received_at: str | None = None
    software_count: int
    collector_warnings: list[str] = Field(default_factory=list)
    sources: list[EndpointSourceState] = Field(default_factory=list)


class EndpointSoftwareChangeInfo(BaseModel):
    device_id: str
    snapshot_id: str
    event_type: Literal["installed", "removed", "updated"]
    display_name: str
    old_version: str | None = None
    new_version: str | None = None
    observed_at: str | None = None


class EndpointSoftwareChangeFeedItem(EndpointSoftwareChangeInfo):
    """A software-change event annotated with the device it happened on, for
    the cross-device recent-changes feed (``GET /endpoint/changes``)."""

    hostname: str
    asset_id: str | None = None


class EndpointSoftwareItemInfo(EndpointSoftwareItem):
    name: str
    version: str | None = None
    publisher: str | None = None
    architecture: str | None = None
    source: str
    install_location: str | None = None


SoftwareCveMatchStatus = Literal["vulnerable", "fixed", "not_applicable", "unknown"]


class SoftwareCveMatchInfo(BaseModel):
    """One vendor-advisory statement about one CVE on one endpoint (Track E M1).

    ``status`` is four-valued on purpose. ``unknown`` is a first-class answer —
    an endpoint whose distribution could not be resolved carries an ``unknown``
    row with ``unknown_reason`` set and an empty ``cve_id``, rather than
    silently reading as clean. See docs/software-cve-matching.md.
    """

    device_id: str
    hostname: str | None = None
    # The tracked finding this match produced (Track E, M3), or null. Only a
    # ``vulnerable`` match with a published fix becomes one, so most rows carry
    # no link and that is the answer rather than a gap.
    vuln_id: str | None = None
    snapshot_id: str | None = None
    # "" on an ``unknown`` row, which is about a package set rather than a CVE.
    cve_id: str = ""
    status: SoftwareCveMatchStatus = "unknown"
    # The distribution's own word (critical/high/medium/low/negligible/unknown),
    # never a CVSS score re-derived here.
    severity: str = "unknown"
    source_package: str = ""
    installed_package: str = ""
    installed_version: str | None = None
    fixed_version: str | None = None
    advisory_id: str | None = None
    advisory_url: str | None = None
    provider: str = ""
    distro: str | None = None
    distro_release: str | None = None
    purl: str | None = None
    cpe23: str | None = None
    unknown_reason: str | None = None
    feed_date: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    matched_at: str | None = None


class SoftwareCveMatchRunSummary(BaseModel):
    """Result of a matcher run over one device."""

    device_id: str
    snapshot_id: str | None = None
    distro: str | None = None
    distro_release: str | None = None
    packages_total: int = 0
    packages_assessed: int = 0
    # Packages the matcher could not put the question for at all — a non-distro
    # source, an unparsable version, an unresolved release.
    packages_unassessed: int = 0
    matches: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    # See SoftwareCveMatchTenantRunSummary.lifecycle.
    lifecycle: dict[str, int] = Field(default_factory=dict)


class SoftwareCveMatchTenantRunSummary(BaseModel):
    """Result of a matcher run over every device in a tenant."""

    tenant_id: str
    devices: int = 0
    matches: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    results: list[SoftwareCveMatchRunSummary] = Field(default_factory=list)
    # What the same run did to the tracked-finding lifecycle (Track E, M3): a
    # refresh that produced matches but created nothing is a real answer (no
    # match had a published fix) and has to be visible as one.
    lifecycle: dict[str, int] = Field(default_factory=dict)


class AdvisoryProviderStatus(BaseModel):
    """Provenance of one vendor-advisory dataset, mirroring ``EnrichmentDb``."""

    name: str
    distro: str
    path: str
    present: bool = False
    source: str | None = None
    updated: str | None = None
    entries: int = 0
    releases: list[str] = Field(default_factory=list)
    error: str | None = None


class SoftwareCveMatchSummary(BaseModel):
    """Tenant-wide tallies, plus which advisory data produced them."""

    total: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    vulnerable_by_severity: dict[str, int] = Field(default_factory=dict)
    last_matched_at: str | None = None
    providers: list[AdvisoryProviderStatus] = Field(default_factory=list)


class PatchGapItem(BaseModel):
    """One package to upgrade, and every CVE that upgrade closes (Track E M2)."""

    installed_package: str
    source_package: str = ""
    installed_version: str | None = None
    #: The newest fix among this package's CVEs. ``None`` when the published
    #: fixes could not be ordered — the client must then show no command, since
    #: a guessed target may not close every CVE listed.
    target_version: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cve_count: int = 0
    worst_severity: str = "unknown"
    by_severity: dict[str, int] = Field(default_factory=dict)
    distro: str | None = None
    distro_release: str | None = None
    upgrade_command: str | None = None


class DevicePatchGap(BaseModel):
    """One endpoint's outstanding upgrades, worst first (Track E M2)."""

    device_id: str
    hostname: str | None = None
    packages_to_upgrade: int = 0
    cves_closed_by_upgrade: int = 0
    #: Vulnerable findings the vendor has published no fix for. Counted, but
    #: deliberately not part of the gap: there is no command that closes them.
    unfixed_findings: int = 0
    worst_severity: str = "unknown"
    #: One command for every actionable package on the host. ``None`` when the
    #: host mixes package grammars or nothing is actionable.
    combined_upgrade_command: str | None = None
    gaps: list[PatchGapItem] = Field(default_factory=list)


class TenantPatchGapDevice(BaseModel):
    """One device's line in the estate-wide patch gap."""

    device_id: str
    hostname: str | None = None
    packages_to_upgrade: int = 0
    cves_closed_by_upgrade: int = 0
    unfixed_findings: int = 0
    worst_severity: str = "unknown"


class TenantPatchGap(BaseModel):
    """Estate-wide patch gap. Totals cover the tenant even when the device
    list is truncated, so a capped list never understates the estate."""

    tenant_id: str
    devices_with_gaps: int = 0
    packages_to_upgrade: int = 0
    cves_closed_by_upgrade: int = 0
    unfixed_findings: int = 0
    devices: list[TenantPatchGapDevice] = Field(default_factory=list)
    truncated: bool = False


class VulnerabilityDetectorInfo(BaseModel):
    """One detector that observed a tracked finding (#451). Read-only.

    ``detector`` is ``pulse``, ``pulse-plugin``, ``nuclei`` or ``nmap-nse``;
    ``ref`` the pulse origin, plugin name, nuclei template id or NSE script; ``host`` the address as the
    scanner addressed it — ``null`` on an entry migration 0079 derived from a
    row's ``script_id``, which never recorded it. A verification re-scan is
    built from these and may only close the finding once every one of them has
    looked again (docs/vulnerability-lifecycle.md).
    """

    detector: str
    ref: str | None = None
    host: str | None = None
    port: str | None = None
    last_run_id: str | None = None
    last_seen_at: str | None = None
    # Pulse: the offline CVE ruleset the match was made with. A
    # verification has to match with one at least as new. A Pulse plugin:
    # ``sha256:<hex>`` of the plugin file; a verification has to run the same one.
    ruleset: str | None = None


class VulnerabilityInfo(BaseModel):
    """One tracked finding with its lifecycle and SLA state (#145).

    Distinct from ``VulnerabilityItem`` above, which is a *run's* finding read
    off disk and scored per request. This is the persistent entity: the same
    finding across runs, plus everything a person decided about it. ``sla_state``
    and nothing else is derived per response — see the model docstring for why
    breach is not a column.
    """

    vuln_id: str
    tenant_id: str
    asset_id: str
    finding_key: str
    # The domain the scan resolved, and the address it reached. Null when the
    # asset has no identifier of that kind. Both, because a domain scan's
    # finding is unreadable as an address alone.
    primary_fqdn: str | None = None
    primary_ip: str | None = None
    # Which observer produced it: "scan", "endpoint_software" or
    # "retro_match". The console branches on this — a software finding has a
    # package where a scan finding has a port, and neither a software nor a
    # retro finding is verifiable by a re-scan.
    source: str = "scan"
    device_id: str | None = None
    finding_type: str | None = None
    detector_source: str | None = None
    template_id: str | None = None
    remediation: str | None = None
    cve: str | None = None
    bdu_ids: list[str] = Field(default_factory=list)
    bdu_source: str | None = None
    bdu_updated: str | None = None
    bdu_source_sha256: str | None = None
    cwe: list[str] = Field(default_factory=list)
    script_id: str | None = None
    port: str | None = None
    # Every detector that has observed it, newest first (#451). ``script_id``
    # above is only the first one's.
    detectors: list[VulnerabilityDetectorInfo] = Field(default_factory=list)
    finding_evidence: dict[str, Any] | None = None
    title: str = ""
    severity: str = "unknown"
    risk_level: str | None = None
    risk_assessment: dict[str, Any] | None = None
    risk_explanation: str | None = None
    contextual_score: float | None = None
    cvss: float | None = None
    in_kev: bool = False
    exploit_maturity: str | None = None
    network_exposure: str | None = None
    network_exposure_source: str | None = None
    state: str
    state_changed_at: str | None = None
    state_changed_by: str | None = None
    assignee: str | None = None
    owner_team: str | None = None
    due_at: str | None = None
    sla_days: int | None = None
    sla_source: str | None = None
    sla_state: str
    # Accepted risk. ``exception_until``/``exception_by`` describe what is in
    # force (the approved window, and who approved it); the workflow around it
    # is ``exception_state`` and the request/decision pair below (#348). A
    # pending request has ``exception_state == "exception_requested"`` and no
    # ``exception_until`` at all — nothing is suspended until it is approved.
    # A request for an *extension* is the case worth reading twice: the
    # acceptance in force keeps its own fields (``exception_until``,
    # ``exception_reason``, ``exception_by``, ``exception_approved_*``) while
    # ``exception_state`` says ``exception_requested`` and the request fields
    # say what is being asked for now.
    exception_until: str | None = None
    exception_reason: str | None = None
    exception_by: str | None = None
    exception_state: str = "none"
    exception_requested_by: str | None = None
    exception_requested_at: str | None = None
    exception_requested_until: str | None = None
    exception_decided_by: str | None = None
    exception_decided_at: str | None = None
    exception_decision_note: str | None = None
    exception_requested_reason: str | None = None
    exception_approved_at: str | None = None
    exception_approved_requested_by: str | None = None
    exception_expired_at: str | None = None
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    sla_started_at: str | None = None
    first_seen_run_id: str | None = None
    last_seen_run_id: str | None = None
    observation_count: int = 1
    reopen_count: int = 0
    closed_at: str | None = None
    ticket_system: str | None = None
    ticket_key: str | None = None
    ticket_url: str | None = None
    # Inbound sync bookkeeping (#347), read-only. ``ticket_synced_at`` is the
    # last *attempt*, and ``ticket_sync_error`` says whether it worked — the
    # pair is how a link that broke (a renamed key, a revoked token) is
    # visible on the finding instead of only in the worker's log.
    ticket_synced_at: str | None = None
    ticket_sync_error: str | None = None
    # The tracker's own status as of that read ("Done", "6", "Active"). The
    # poller applies a suggestion only when it changes, so this is also the
    # answer to "why did the last poll not move this finding".
    ticket_remote_status: str | None = None
    # Closed-loop remediation (#183). Read-only: ``machine_verified`` is set by
    # the ingest path when a dispatched verification run failed to re-observe
    # the finding, never by a request body.
    machine_verified: bool = False
    verification_job_id: str | None = None
    last_verified_at: str | None = None
    closure_reason: str | None = None
    # False-positive verdict, expiring. ``fp_suppressed`` is derived on read —
    # it is the verdict *and* an unexpired ``fp_suppress_until``, which is what
    # decides whether a re-observation re-opens the finding.
    fp_reason: str | None = None
    fp_marked_by: str | None = None
    fp_marked_at: str | None = None
    fp_evidence: dict[str, Any] = Field(default_factory=dict)
    fp_suppress_until: str | None = None
    fp_observations: int = 0
    fp_suppressed: bool = False
    # Retro matching (docs/retro-cve-matching.md): how sure the matcher is
    # (``vendor_advisory`` | ``version_range``) and what it saw — product,
    # version, CPE, NVD range, feed date, advisory. NULL for observed findings.
    match_confidence: str | None = None
    match_evidence: dict[str, Any] | None = None


class VulnerabilityEventInfo(BaseModel):
    """One audit entry. ``actor`` is null when the platform, not a person, did it."""

    id: int
    vuln_id: str
    tenant_id: str
    occurred_at: str | None = None
    kind: str
    from_state: str | None = None
    to_state: str | None = None
    actor: str | None = None
    note: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)


class VulnerabilityTransitionRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/transition``.

    ``note`` is optional in general but is the only way to record *why* a
    finding was closed, which is the transition anyone auditing this will ask
    about first.
    """

    state: Literal["OPEN", "ACKNOWLEDGED", "PLANNED", "FIXING", "VERIFYING", "CLOSED"]
    note: str | None = Field(default=None, max_length=2000)


class VulnerabilityAssignRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/assign``. An explicit ``null``
    clears the field; an omitted key leaves it untouched."""

    assignee: str | None = Field(default=None, max_length=320)
    owner_team: str | None = Field(default=None, max_length=200)
    note: str | None = Field(default=None, max_length=2000)


class VulnerabilityExceptionRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/exception`` — asking for acceptance.

    Both fields are required: an acceptance with no expiry is a decision nobody
    revisits, and one with no reason cannot be reviewed by whoever inherits it
    — or by the person who now has to approve it (#348).
    """

    until: datetime
    reason: str = Field(min_length=1, max_length=2000)


class VulnerabilityExceptionDecision(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/exception/approve`` and ``/reject``.

    The expiry and the justification are the *request*'s, and the approver does
    not get to edit them here: an approval that could rewrite what it approves
    is a second request signed by one person. Changing the window means asking
    again. ``note`` is the approver's own comment, optional on an approval and
    the useful half of a rejection.
    """

    note: str | None = Field(default=None, max_length=2000)


class RiskAcceptanceInfo(BaseModel):
    """One row of the risk-acceptance register (``GET /risk-register``, #348).

    ``status`` is derived from the expiry against now, not read off
    ``exception_state``: the sweep that records a lapse runs on a worker's
    tick, and a register that waited for it would show an acceptance that ran
    out an hour ago as still in force. ``self_approved`` names the rows where
    the requester and the approver are the same account — pre-#348 acceptances,
    which are reported rather than hidden.
    """

    vuln_id: str
    tenant_id: str
    asset_id: str
    title: str = ""
    cve: str | None = None
    severity: str = "unknown"
    state: str
    status: str
    exception_state: str
    reason: str | None = None
    requested_by: str | None = None
    requested_at: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None
    decision_note: str | None = None
    until: str | None = None
    days_remaining: int | None = None
    assignee: str | None = None
    owner_team: str | None = None
    asset_owner: str | None = None
    business_service: str | None = None
    self_approved: bool = False


class VulnerabilityFalsePositiveRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/false-positive``.

    ``reason`` and an expiry are mandatory for the same reason they are on an
    exception, even though the two decisions are opposites: a suppression with
    no end date is a finding that leaves the picture and never returns to it.
    ``suppress_days`` is bounded rather than free so that "forever" cannot be
    spelled at all.

    ``evidence`` is free-form on purpose — the run, the port, an excerpt of the
    output, links to artefacts. It is what makes the verdict re-checkable by
    the person who inherits it, and no fixed shape would fit every detector.
    """

    reason: str = Field(min_length=1, max_length=2000)
    suppress_days: int = Field(
        default=90,
        ge=1,
        le=365,
        description="Days the verdict stops a re-observation from re-opening the finding.",
    )
    evidence: dict[str, Any] = Field(default_factory=dict)


class VulnerabilityCommentRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/comment`` (#138)."""

    note: str = Field(min_length=1, max_length=2000)


class VulnerabilityTicketRequest(BaseModel):
    """Body for ``POST /vulnerabilities/{id}/ticket`` — link, not create.

    Native Jira/ServiceNow/SMAX/DefectDojo creation is the 10.3/P2 transport
    over the existing delivery queue. This only records where the work lives.
    """

    system: Literal["jira", "servicenow", "smax", "defectdojo", "github", "gitlab", "other"]
    key: str | None = Field(default=None, max_length=200)
    url: str | None = Field(default=None, max_length=2000)
    note: str | None = Field(default=None, max_length=2000)


class BulkActionItemResult(BaseModel):
    """What one id in a bulk request got (#346).

    ``outcome`` is the single-id route's status code, said in words: ``ok`` is
    its 200, ``not_found`` its 404 (no such id *in the scope this caller writes
    in* — a foreign tenant's id is reported missing, never forbidden),
    ``conflict`` its 409, ``invalid`` its 422. ``error`` carries the refusal's
    own message so an operator does not have to guess which of a batch's
    hundred ids was already closed.

    ``deadline`` is the one outcome that is not a status code: the batch spent
    its time budget before reaching this id, so the verb was never asked of it.
    It is not a refusal and not a failure of the finding — it is work left to
    do, and the caller sends those ids again.
    """

    id: str
    ok: bool
    outcome: Literal["ok", "not_found", "conflict", "invalid", "deadline"]
    error: str | None = None


class BulkActionReport(BaseModel):
    """The answer a bulk request gets: what happened to each id (#346).

    A batch is a partial success by design — one closed finding in a selection
    of two hundred must not refuse the other hundred and ninety-nine — so the
    envelope is a report and the status is 200 even when ``failed`` is nonzero.
    A caller wanting all-or-nothing checks ``failed == 0`` — which counts only
    what the API *refused*. ``not_attempted`` is counted apart from it: an id
    the time budget cut the loop before was never asked anything, and reporting
    eighty of those as eighty failures is how a pipeline alerts on a batch that
    rejected nothing. ``failed + not_attempted + succeeded == len(results)``.

    ``replayed`` is true when this answer came out of the ``Idempotency-Key``
    record of an earlier identical request rather than from work done now. The
    status code says so too (200 on a replay, where a fresh batch answers 200
    as well), so the flag is what a client actually reads.

    ``deadline`` is true when the batch stopped on its time budget
    (``OCTO_BULK_ACTION_BUDGET_SECONDS``) rather than on the end of its id
    list: the ids it never reached carry outcome ``deadline``, and counting
    them is what "N left" is made of. Still 200 and still a report — the
    request did part of the work and says which part — so a client that wants
    the rest sends those ids in a new request, under a **new** key: retrying
    this one replays this report, which is how it learns nothing was lost.

    ``aborted`` is true when the batch stopped on something no per-id outcome
    describes — a deadlock, a tracker call that timed out — after applying part
    of itself. That request itself answered 500; this report is only ever seen
    as the *replay* of one, which is how a retry learns which ids landed
    instead of sending them again. ``requested`` then still counts every id
    given, so ``requested - len(results)`` is what the batch never reached.
    """

    action: str
    requested: int
    succeeded: int
    failed: int
    not_attempted: int = 0
    results: list[BulkActionItemResult]
    replayed: bool = False
    aborted: bool = False
    deadline: bool = False


# One body per verb, selected by ``action`` — a discriminated union rather than
# one model with five optional payloads, so that a ``transition`` batch missing
# its ``state`` is a 422 from the schema instead of a KeyError from the service.
# ``payload`` nests the *existing* single-verb request model unchanged: bulk and
# hand-applied must validate identically, and re-declaring the fields here is
# how the two would drift.
#
# ``max_length`` mirrors ``bulk_actions.MAX_BULK_IDS``, and the per-id one
# ``bulk_actions.MAX_BULK_ID_LENGTH`` — the count bounds the batch, the length
# bounds the audit row that has to name every id inside a 16 KiB document.
# Both spelled as literals because a schema field's constraint has to be a
# constant for the OpenAPI document to carry it; ``bulk_actions.validate_ids``
# re-checks the same bounds so a caller reaching the service directly is
# refused too.
class _BulkVulnerabilityBase(BaseModel):
    vuln_ids: list[Annotated[str, Field(max_length=48)]] = Field(min_length=1, max_length=200)


class BulkVulnerabilityAssign(_BulkVulnerabilityBase):
    action: Literal["assign"]
    # Defaulted, unlike the others: an assign with no fields set is the
    # "unassign these" the single route already accepts.
    payload: VulnerabilityAssignRequest = Field(default_factory=VulnerabilityAssignRequest)


class BulkVulnerabilityTransition(_BulkVulnerabilityBase):
    action: Literal["transition"]
    payload: VulnerabilityTransitionRequest


class BulkVulnerabilityException(_BulkVulnerabilityBase):
    action: Literal["exception"]
    payload: VulnerabilityExceptionRequest


class BulkVulnerabilityTicket(_BulkVulnerabilityBase):
    action: Literal["ticket"]
    payload: VulnerabilityTicketRequest


class BulkVulnerabilityFalsePositive(_BulkVulnerabilityBase):
    action: Literal["false_positive"]
    payload: VulnerabilityFalsePositiveRequest


BulkVulnerabilityRequest = Annotated[
    BulkVulnerabilityAssign
    | BulkVulnerabilityTransition
    | BulkVulnerabilityException
    | BulkVulnerabilityTicket
    | BulkVulnerabilityFalsePositive,
    Field(discriminator="action"),
]


class AssetImportRequest(BaseModel):
    """Body for ``POST /api/assets/import`` (#350).

    ``content`` is the file's text, already decoded — the console reads the
    upload as UTF-8 and falls back to Windows-1251, which is what Excel in a
    Russian locale writes. ``dry_run`` defaults to true: applying is the
    explicit act. ``context_source`` names the system the file came from and is
    recorded on every change; ``operator`` is not offered, because it is what
    marks a hand edit and an import must not be able to claim one.
    ``link_new_identifiers`` lets a row that found its asset by one identifier
    attach another the registry has never seen; without it such a row is a
    ``new_identifier`` conflict.
    """

    model_config = ConfigDict(extra="forbid")

    format: Literal["csv", "json"]
    # Characters, not bytes; the service applies the byte ceiling.
    content: str = Field(min_length=1, max_length=2 * 1024 * 1024)
    dry_run: bool = True
    context_source: Literal["cmdb", "ad", "other"] = "cmdb"
    overwrite_operator_edits: bool = False
    link_new_identifiers: bool = False


class AssetImportChange(BaseModel):
    old: str | int | None = None
    new: str | int | None = None


class AssetImportRow(BaseModel):
    """One data row's outcome. ``row`` counts data rows from 1, header excluded.

    ``conflicting_fields`` names the fields of an ``operator_override`` and the
    ``kind:value`` identifiers of a ``new_identifier``.
    """

    row: int
    status: Literal["create", "update", "unchanged", "conflict", "invalid"]
    key: str
    code: str | None = None
    message: str | None = None
    asset_id: str | None = None
    changes: dict[str, AssetImportChange] = Field(default_factory=dict)
    identifiers_added: list[str] = Field(default_factory=list)
    conflicting_fields: list[str] = Field(default_factory=list)


class AssetImportReport(BaseModel):
    """What an import did, or — with ``dry_run`` — would do, row by row.

    ``counts`` sums ``rows`` by status and ``codes`` by reason code
    (``ambiguous_match``, ``operator_override``…). ``replayed`` is true when the
    answer came from the ``Idempotency-Key`` record of an earlier apply.
    """

    dry_run: bool
    format: str
    sha256: str
    context_source: str
    overwrite_operator_edits: bool
    link_new_identifiers: bool = False
    total: int
    counts: dict[str, int]
    codes: dict[str, int]
    ignored_columns: list[str]
    rows: list[AssetImportRow]
    replayed: bool = False


class BulkAssetRequest(BaseModel):
    """Body for ``POST /api/assets/bulk`` — one context update, many assets.

    ``action`` has a single member and is still there: it makes the body the
    same shape as the vulnerability batch, and an asset verb added later is a
    new member rather than a new endpoint.

    ``payload`` is ``PATCH /api/assets/{id}``'s body unchanged, including its
    "an explicit null clears the field, an omitted key leaves it untouched"
    contract — which is why the route sends ``exclude_unset``.
    """

    action: Literal["context"] = "context"
    asset_ids: list[Annotated[str, Field(max_length=48)]] = Field(min_length=1, max_length=200)
    payload: UpdateAssetRequest


class SlaPolicyInfo(BaseModel):
    policy_id: str
    tenant_id: str
    # null = this severity's tenant-wide fallback.
    asset_criticality: int | None = None
    severity: str
    remediation_days: int
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None


class SlaPolicyRequest(BaseModel):
    """Body for ``PUT /vulnerabilities/sla-policies`` — upsert by scope."""

    severity: Literal["critical", "high", "medium", "low", "unknown"]
    remediation_days: int = Field(ge=1, le=3650)
    asset_criticality: int | None = Field(default=None, ge=0, le=4)


class SlaEscalationPolicyInfo(BaseModel):
    """The tenant's SLA escalation policy (#349).

    ``configured`` distinguishes "a tenant admin turned this off" from "nobody
    has set it up", which read identically otherwise — every other field is at
    its all-off default in both cases.
    """

    tenant_id: str
    enabled: bool
    escalate_after_days: int
    escalate_to: str | None = None
    escalate_owner_team: str | None = None
    bump_severity: bool
    digest_enabled: bool
    configured: bool
    updated_at: str | None = None
    updated_by: str = ""


class SlaEscalationPolicyRequest(BaseModel):
    """Body for ``PUT /vulnerabilities/sla-escalation``. One row per tenant."""

    enabled: bool = False
    escalate_after_days: int = Field(default=0, ge=0, le=365)
    escalate_to: str | None = Field(default=None, max_length=320)
    escalate_owner_team: str | None = Field(default=None, max_length=200)
    bump_severity: bool = False
    digest_enabled: bool = False


class VulnerabilitySummary(BaseModel):
    """Aggregates for the Vulnerability Center header and the Risk Dashboard
    (#135, #137). ``estate_risk`` is the worst open NIST ``risk_level``."""

    total: int
    cve_findings: int = 0
    non_cve_findings: int = 0
    open_total: int
    untriaged: int
    unassigned: int = 0
    estate_risk: str | None = None
    by_state: dict[str, int] = Field(default_factory=dict)
    by_severity_open: dict[str, int] = Field(default_factory=dict)
    # external | internal | unknown; a finding scored without the signal counts
    # as unknown, so the three keys always add up to ``open_total``.
    by_network_exposure_open: dict[str, int] = Field(default_factory=dict)
    by_risk_level_open: dict[str, int] = Field(default_factory=dict)
    by_sla: dict[str, int] = Field(default_factory=dict)
    breached: int
    worst_breached_severity: str | None = None
    closed_total: int = 0
    machine_verified_closed: int = 0
    manual_closed: int = 0
    # Percentage of closures a scan confirmed, 0-100.
    machine_verification_rate: float = 0.0
    generated_at: str | None = None


class RiskScoreSnapshotInfo(BaseModel):
    """Historical risk snapshot schema (#144, Track C)."""

    snapshot_id: str
    tenant_id: str
    recorded_at: str | None = None
    estate_risk: str | None = None
    open_total: int = 0
    total: int = 0
    untriaged: int = 0
    unassigned: int = 0
    breached: int = 0
    worst_breached_severity: str | None = None
    by_severity_open: dict[str, int] = Field(default_factory=dict)
    by_risk_level_open: dict[str, int] = Field(default_factory=dict)
    by_state: dict[str, int] = Field(default_factory=dict)
    by_sla: dict[str, int] = Field(default_factory=dict)
    source: str = "run"


class TenantPosture(BaseModel):
    """One customer's risk posture for the MSSP comparison (#139).

    ``declared_internet_assets`` is operator-set ``exposure_level='internet'``,
    not a scan measurement (#171).
    """

    tenant_id: str
    name: str
    status: str
    estate_risk: str | None = None
    open_total: int = 0
    unassigned: int = 0
    breached: int = 0
    in_kev_open: int = 0
    unowned_assets: int = 0
    declared_internet_assets: int = 0


class AssetInventorySummary(BaseModel):
    """Tenant asset posture for the Risk Dashboard (#135).

    ``unowned`` is active+stale assets with no ``owner_email`` — decommissioned
    boxes are out of the working set, so they do not inflate the number.
    Internet-facing exposure is **not** counted: that input does not exist yet
    ([#171](https://github.com/onixus/Shapoclyack/issues/171) / #146).
    """

    total: int
    unowned: int
    by_status: dict[str, int] = Field(default_factory=dict)
    by_criticality: dict[str, int] = Field(default_factory=dict)
    generated_at: str | None = None


class ControlFinding(BaseModel):
    id: str
    domain: str | None = None
    severity: str = "medium"
    detail: str | None = None


class ControlCoverage(BaseModel):
    checked: int = 0
    total: int = 0
    # True when the control is "ok" over part of what it covers (the TLS
    # control: some endpoints only partly checked); the overall verdict then
    # reads "partial".
    partial: bool = False


class ControlItem(BaseModel):
    control: str
    title: str
    status: Literal["ok", "weak", "fail", "not_checked", "error"]
    impact: str
    coverage: ControlCoverage = Field(default_factory=ControlCoverage)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    top_findings: list[ControlFinding] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    why: str = ""
    risk_level: str = "unassessed"


class OrgProfileControlsSummary(BaseModel):
    # "partial": part of the matrix passed and part was never evaluated. Kept
    # distinct from "ok" so an unevaluated control cannot read as a pass.
    overall_verdict: Literal["ok", "weak", "fail", "partial", "not_checked", "error"]
    overall_risk: str = "unassessed"
    controls: list[ControlItem] = Field(default_factory=list)
    evaluated_at: str | None = None


class RelatedDomainEvidence(BaseModel):
    source: str
    indicator: str | None = None
    detail: str | None = None


class RelatedDomainCandidate(BaseModel):
    domain: str
    status: Literal["confirmed", "candidate"]
    confidence: float
    sources: list[str] = Field(default_factory=list)
    evidence: list[RelatedDomainEvidence] = Field(default_factory=list)


class RelatedDomainsSummary(BaseModel):
    status: str = "ok"
    seed_domains: list[str] = Field(default_factory=list)
    confirmed_count: int = 0
    candidate_count: int = 0
    total_candidates: int = 0
    truncated: bool = False
    # Candidate domains contributed per source; an enabled source sitting at 0
    # is a fact about coverage, not an absence of relatives.
    sources_evaluated: dict[str, int] = Field(default_factory=dict)
    auto_merged: bool = False
    merge_into_scope: bool = False
    merged_domains: list[str] = Field(default_factory=list)
    disclaimer: str = ""
    candidates: list[RelatedDomainCandidate] = Field(default_factory=list)
    evaluated_at: str | None = None


class OrgProfileDetail(BaseModel):
    run_id: str
    seed_domains: list[str] = Field(default_factory=list)
    ownership: dict[str, Any] | None = None
    #: True when ``ownership`` was withheld because the caller is a viewer.
    ownership_restricted: bool = False
    related_domains: RelatedDomainsSummary | None = None
    controls: OrgProfileControlsSummary | None = None
    promoted_domains: list[str] = Field(default_factory=list)
    generated_at: str | None = None


class PromoteDomainResponse(BaseModel):
    domain: str
    promoted: bool = True
    message: str
    promoted_at: str | None = None


class PromotedDomainInfo(BaseModel):
    """One row of a tenant's promoted related domains (org_profile M4)."""

    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    domain: str
    source_run_id: str = ""
    promoted_by: str = ""
    promoted_at: datetime


class BreachSummary(BaseModel):
    name: str
    title: str | None = None
    domain: str | None = None
    breach_date: str | None = None
    pwn_count: int = 0
    description: str | None = None
    data_classes: list[str] = Field(default_factory=list)
    has_passwords: bool = False
    is_verified: bool = True
    is_sensitive: bool = False
    masked_identifiers: list[str] = Field(default_factory=list)


class DomainBreachDetail(BaseModel):
    status: str
    reason: str | None = None
    breaches_count: int = 0
    accounts_count: int = 0
    breaches: list[BreachSummary] = Field(default_factory=list)


class CredentialLeaksSummary(BaseModel):
    status: str
    skipped_reason: str | None = None
    provider: str = "hibp"
    checked_domains: int = 0
    attempted_domains: int = 0
    total_domains: int = 0
    breaches_count: int = 0
    accounts_count: int = 0
    seed_domains: list[str] = Field(default_factory=list)
    domains: dict[str, DomainBreachDetail] = Field(default_factory=dict)
    truncated: bool = False
    evaluated_at: str | None = None


class LeakIdentifiersResponse(BaseModel):
    run_id: str
    total_identifiers: int = 0
    domains: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    #: False when ``credential_leaks.reveal_identifiers`` was left off, in which
    #: case ``domains`` is empty by design rather than for lack of data.
    revealed: bool = True
    withheld_reason: str | None = None
    withheld_identifiers: int = 0
    generated_at: str | None = None


# --------------------------------------------------------------- compliance


class ComplianceFrameworkInfo(BaseModel):
    """One catalogue in ``api/services/compliance/frameworks.py`` (Sprint 4)."""

    framework_id: str
    name: str
    version: str
    scope_note: str
    control_count: int
    #: ``ru`` for the built-in Russian catalogues. The console must not keep its
    #: own copy of that set. Custom imports stay ``en``.
    labels: Literal["ru", "en"] = "en"


class ComplianceEvidenceItem(BaseModel):
    kind: str  # finding | asset | software
    ref_id: str
    label: str
    severity: str
    detail: str = ""
    signals: list[str] = Field(default_factory=list)
    cve: str | None = None
    bdu_ids: list[str] = Field(default_factory=list)
    #: An accepted risk is evidence an auditor should see, but it does not fail
    #: the control — the framework's own risk-acceptance process covers it.
    accepted: bool = False


class ComplianceControlStatus(BaseModel):
    control_id: str
    #: Paragraph or measure this observation refers to, when ``control_id`` is a
    #: catalogue label (order 117's shorthand, ``КИИ.*``) rather than a code in
    #: the document. Empty means ``control_id`` is already that code. Reports
    #: print this, not the label.
    citation: str = ""
    title: str
    #: passed | failed | not_assessed
    status: str
    rationale: str = ""
    signals: list[str] = Field(default_factory=list)
    #: Signal groups that fail the control only together, on the same piece of
    #: evidence — "an admin service *on an internet-facing asset*". Shown next
    #: to ``signals`` so a reader can tell which of the two a control uses.
    combinations: list[list[str]] = Field(default_factory=list)
    severity_floor: str = "low"
    failing_count: int = 0
    accepted_count: int = 0
    evidence: list[ComplianceEvidenceItem] = Field(default_factory=list)
    #: Remediation text for the observation that failed this control, in
    #: Russian for the Russian catalogues. Non-empty only when ``status`` is
    #: ``failed``; the empty string at ``passed`` / ``not_assessed`` *is*
    #: «не требуется». It never states compliance with a document.
    recommendation: str = ""
    not_assessed_reason: str | None = None
    framework_id: str | None = None


class CompliancePosture(BaseModel):
    """Assessed posture for one framework. ``coverage_score`` is the share of
    *assessed* controls that pass, never a claim about the whole standard."""

    framework_id: str
    name: str
    version: str
    scope_note: str
    generated_at: str
    asset_count: int = 0
    open_findings: int = 0
    #: Findings an unexpired false-positive verdict is holding out of the active
    #: population this posture was assessed from. Reported, never subtracted:
    #: the score is not docked for honest triage, but a reader has to be able to
    #: see how much of the estate the score did not look at.
    suppressed_findings: int = 0
    evidence_provenance: dict[str, Any] = Field(default_factory=dict)
    controls_total: int = 0
    controls_assessed: int = 0
    controls_passed: int = 0
    controls_failed: int = 0
    controls_not_assessed: int = 0
    coverage_score: float | None = None
    controls: list[ComplianceControlStatus] = Field(default_factory=list)


# ------------------------------------------------------------ report factory


class TenantBrandingInfo(BaseModel):
    tenant_id: str
    org_name: str | None = None
    primary_color: str | None = None
    accent_color: str | None = None
    #: Base64 PNG; validated on write so a bad logo fails the PATCH, not the
    #: scheduled render.
    logo_png: str | None = None
    footer_text: str | None = None
    contact_email: str | None = None
    updated_at: str | None = None
    updated_by: str | None = None


class TenantBrandingRequest(BaseModel):
    org_name: str | None = Field(default=None, max_length=200)
    primary_color: str | None = Field(default=None, max_length=16)
    accent_color: str | None = Field(default=None, max_length=16)
    logo_png: str | None = Field(default=None, max_length=524_288)
    footer_text: str | None = Field(default=None, max_length=500)
    contact_email: str | None = Field(default=None, max_length=320)


class ReportTemplateInfo(BaseModel):
    template_id: str
    tenant_id: str
    name: str
    kind: str
    framework_id: str | None = None
    sections: dict[str, bool] = Field(default_factory=dict)
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None


class ReportTemplateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["executive", "technical", "compliance"] = "executive"
    framework_id: str | None = Field(default=None, max_length=64)
    #: Absent keys mean "on", so a template written before a section existed
    #: keeps rendering the whole report.
    sections: dict[str, bool] = Field(default_factory=dict)


class ReportTemplateUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    kind: Literal["executive", "technical", "compliance"] | None = None
    framework_id: str | None = Field(default=None, max_length=64)
    sections: dict[str, bool] | None = None


class ReportRecipient(BaseModel):
    transport: Literal["email", "webhook", "s3"]
    target: str = Field(min_length=3, max_length=500)


class ReportScheduleInfo(BaseModel):
    schedule_id: str
    tenant_id: str
    template_id: str
    name: str
    enabled: bool = True
    cron: str
    format: str = "pdf"
    recipients: list[ReportRecipient] = Field(default_factory=list)
    next_run_at: str | None = None
    last_run_at: str | None = None
    last_report_id: str | None = None
    created_at: str | None = None
    created_by: str | None = None


class ReportScheduleRequest(BaseModel):
    template_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    cron: str = Field(min_length=5, max_length=120)
    format: Literal["pdf", "html", "json", "csv", "xlsx"] = "pdf"
    recipients: list[ReportRecipient] = Field(default_factory=list)
    enabled: bool = True


class ReportScheduleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    cron: str | None = Field(default=None, min_length=5, max_length=120)
    format: Literal["pdf", "html", "json", "csv", "xlsx"] | None = None
    recipients: list[ReportRecipient] | None = None
    enabled: bool | None = None


class ReportDeliveryEntry(BaseModel):
    transport: str | None = None
    target: str | None = None
    #: delivered | failed | skipped — one entry per recipient, because "sent"
    #: is not true when three of four bounced.
    status: str
    error: str | None = None


class GeneratedReportInfo(BaseModel):
    report_id: str
    tenant_id: str
    template_id: str | None = None
    schedule_id: str | None = None
    kind: str
    format: str
    status: str
    title: str = ""
    size_bytes: int = 0
    error: str | None = None
    delivery: list[ReportDeliveryEntry] = Field(default_factory=list)
    generated_at: str | None = None
    generated_by: str | None = None


class ReportVerifyFile(BaseModel):
    name: str
    #: What the manifest says, and what the store holds now.
    sha256: str | None = None
    actual_sha256: str | None = None
    #: ok | modified | missing
    status: str


class ReportVerifyInfo(BaseModel):
    """Result of re-checking a stored report against its signed manifest (#355)."""

    report_id: str
    #: valid | valid_with_supplied_key | unsigned (no key on this installation) | untrusted | tampered | missing -- see ``reports.manifest.verify``.
    status: str
    signed: bool = False
    signature_valid: bool | None = None
    key_id: str | None = None
    #: Whether the signing key is the one this installation signs with now.
    #: ``None`` when no key is configured here. A rotated key reads ``false``.
    key_matches_installation: bool | None = None
    files: list[ReportVerifyFile] = Field(default_factory=list)
    detail: str | None = None


class GenerateReportRequest(BaseModel):
    """Render now. Either from a stored template, or ad hoc from ``kind``."""

    template_id: str | None = Field(default=None, max_length=64)
    kind: Literal["executive", "technical", "compliance"] = "executive"
    framework_id: str | None = Field(default=None, max_length=64)
    sections: dict[str, bool] | None = None
    format: Literal["pdf", "html", "json", "csv", "xlsx"] = "pdf"
    title: str | None = Field(default=None, max_length=300)


# --------------------------------------------------------------------------
# Adoption metrics (ROADMAP Track E, "What to measure")
# --------------------------------------------------------------------------


class AdoptionFindings(BaseModel):
    """Window-scoped remediation outcomes. Shares are ``None`` with no denominator."""

    open: int
    accepted_open: int = 0
    # Remediation closures only — false-positive verdicts are the sibling key
    # and are excluded from every metric below, so honest triage of noise
    # cannot move the numbers a team is judged on in either direction.
    closed_in_window: int
    false_positive_in_window: int = 0
    machine_verified_closed: int = 0
    machine_verified_share: float | None = None
    closed_within_sla_share: float | None = None
    # Medians of (closed_at - sla_started_at), in hours.
    mttr_hours: float | None = None
    mttr_hours_by_severity: dict[str, float | None] = Field(default_factory=dict)
    reopened_share: float | None = None
    open_per_asset: float | None = None


class AdoptionAssets(BaseModel):
    active: int
    with_owner_share: float | None = None
    with_context_share: float | None = None
    scanned_recently_share: float | None = None
    dual_source_share: float | None = None
    coverage_days: int
    unowned: int = 0


class AdoptionFalsePositiveSource(BaseModel):
    """One detector's noise, as counts plus a share only when it is earned."""

    source: str
    closed: int
    false_positive: int
    # ``None`` below ``source_threshold`` closures: one verdict out of one
    # closure is a data point, not a 100% error rate.
    false_positive_share: float | None = None


class AdoptionFalsePositives(BaseModel):
    """How much of what was closed was noise, and how the verdicts are ageing."""

    in_window: int = 0
    share_of_closures: float | None = None
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_source: list[AdoptionFalsePositiveSource] = Field(default_factory=list)
    # ``scan`` against ``endpoint_software``: which observer was wrong, which
    # is a different and coarser question from which detector was. Unlike
    # ``by_source`` the quiet origin is listed too — it is the comparison that
    # makes the noisy one mean anything.
    by_origin: list[AdoptionFalsePositiveSource] = Field(default_factory=list)
    source_threshold: int = 20
    suppressions_active: int = 0
    # Expired verdicts nothing has re-observed since: the review queue the
    # mandatory expiry exists to create.
    suppressions_lapsed: int = 0
    # Suppressions the scanner broke early because the assessment got worse.
    # On the page deliberately: it is the number that says whether a verdict
    # was hiding something.
    overridden_in_window: int = 0
    median_hours_to_verdict: float | None = None


class AdoptionCoverage(BaseModel):
    """Is the scanner looking at the whole of what it was allowed to look at?

    Every share is ``None`` rather than zero when its denominator is not real.
    ``scan_history_reason`` is why the two scan shares are withheld —
    ``no_scan_history`` or ``partial_scan_history``, since migration 0035 has no
    backfill and the columns fill one run at a time. ``scope_unbounded_reason``
    is why scope coverage is: ``no_scope`` (nothing approved),
    ``no_measurable_scope`` (every approval is a wildcard or a domain suffix,
    neither of which is an address space), or the scan-history reason, because
    a scope share taken off columns that have not filled is the same withheld
    number wearing another tile's clothes.

    Scope coverage counts **approvals reached**, not addresses: a share of an
    address space reported 2.9% for a fully scanned /22 and could not tell an
    empty subnet from an unscanned one. ``scope_uncovered_entries`` names the
    approved ranges no scan has reached, which is the part an operator acts on.
    """

    coverage_days: int
    assets_with_scan_history: int = 0
    scan_history_share: float | None = None
    scan_history_reason: str | None = None
    scanned_share: float | None = None
    vuln_scanned_share: float | None = None
    approved_entries: int = 0
    denied_entries: int = 0
    measurable_entries: int = 0
    unmeasurable_entries: list[str] = Field(default_factory=list)
    scope_covered_entries: int | None = None
    scope_covered_share: float | None = None
    scope_uncovered_entries: list[str] = Field(default_factory=list)
    scope_unbounded_reason: str | None = None


class AdoptionAnalyst(BaseModel):
    analyst: str
    closed: int
    machine_verified: int


class AdoptionOnboarding(BaseModel):
    tenant_created_at: str | None = None
    first_successful_scan_at: str | None = None
    first_tracked_finding_at: str | None = None
    hours_to_first_scan: float | None = None
    hours_to_first_finding: float | None = None


class AdoptionEnrichmentDataset(BaseModel):
    name: str
    present: bool
    age_days: float | None = None
    stale: bool = False


class AdoptionMetrics(BaseModel):
    tenant_id: str
    window_days: int
    generated_at: str
    findings: AdoptionFindings
    # Additive: the pre-existing console reads `findings`/`assets` and keeps
    # working without knowing these two exist.
    false_positives: AdoptionFalsePositives = Field(default_factory=AdoptionFalsePositives)
    assets: AdoptionAssets
    coverage: AdoptionCoverage | None = None
    analysts: list[AdoptionAnalyst] = Field(default_factory=list)
    onboarding: AdoptionOnboarding
    enrichment: list[AdoptionEnrichmentDataset] = Field(default_factory=list)


# --------------------------------------------------------------------------
# Usage metering and quotas (ROADMAP Track E, enterprise operations & MSSP)
# --------------------------------------------------------------------------


class QuotaResourceUsage(BaseModel):
    """One metered resource. ``limit`` of ``None`` means unlimited.

    ``remaining`` and ``used_ratio`` are then ``None`` too, following the
    Adoption page's rule: a share with nothing to divide by is ``null``, not a
    number that reads as full or empty.
    """

    used: int
    limit: int | None = None
    remaining: int | None = None
    used_ratio: float | None = None
    over_limit: bool = False


class UsageMonth(BaseModel):
    month: str
    scans: int


class TenantUsage(BaseModel):
    tenant_id: str
    period_start: datetime
    period_end: datetime
    # tenant = a limit somebody sold this customer; default = the platform
    # setting they inherited because no row exists.
    quota_source: Literal["tenant", "default"]
    enforced: bool = True
    note: str = ""
    updated_at: datetime | None = None
    updated_by: str = ""
    assets: QuotaResourceUsage
    scans: QuotaResourceUsage
    scan_history: list[UsageMonth] = Field(default_factory=list)


class TenantUsageRow(BaseModel):
    tenant_id: str
    name: str
    status: str
    quota_source: Literal["tenant", "default"]
    assets: QuotaResourceUsage
    scans: QuotaResourceUsage


class TenantUsageSummary(BaseModel):
    period_start: datetime
    period_end: datetime
    tenants: list[TenantUsageRow] = Field(default_factory=list)


class TenantQuotaInfo(BaseModel):
    tenant_id: str
    max_assets: int | None = None
    max_scans_per_month: int | None = None
    quota_source: Literal["tenant", "default"]
    note: str = ""
    updated_at: datetime | None = None
    updated_by: str = ""


class TenantQuotaRequest(BaseModel):
    """``null`` is unlimited for this tenant; 0 is accepted as the same thing.

    Spelled with an explicit ``null`` rather than by omitting the field — an
    omitted one is a 422: a PUT that dropped a limit because a client forgot
    to send it would be a silently widened contract.
    """

    max_assets: int | None = Field(..., ge=0, le=10_000_000)
    max_scans_per_month: int | None = Field(..., ge=0, le=1_000_000)
    note: str = Field(default="", max_length=500)


class RetentionCategoryInfo(BaseModel):
    """One retention category for one tenant (#332).

    ``default_days`` is the platform's window and ``override_days`` the
    tenant's own, ``null`` when it inherits; ``effective_days`` is what the
    reapers apply unless the tenant is on legal hold, when they apply nothing.
    ``0`` in either means "kept until deleted by hand". ``min_days`` and
    ``max_days`` bound what an override may be, and are platform configuration.
    """

    category: str
    description: str
    default_days: int
    override_days: int | None = None
    effective_days: int
    min_days: int
    max_days: int
    source: Literal["tenant", "default"]
    # The stored override lies outside the bounds configured *now* (they moved
    # after it was saved); ``effective_days`` is it clamped to them, which is
    # what the sweeps apply.
    out_of_bounds: bool = False


class LegalHoldInfo(BaseModel):
    """A hold in force. ``reason`` and ``set_by`` are ``null`` for anyone but a
    platform admin: the matter behind a hold can be one the tenant must not
    learn of from its own console."""

    tenant_id: str
    reason: str | None = None
    set_by: str | None = None
    set_at: str | None = None


class RetentionPolicyInfo(BaseModel):
    """A tenant's retention windows, every category listed, and its hold."""

    tenant_id: str
    categories: list[RetentionCategoryInfo]
    note: str = ""
    updated_at: str | None = None
    updated_by: str = ""
    legal_hold: LegalHoldInfo | None = None


class RetentionPolicyRequest(BaseModel):
    """The tenant's overrides, replacing whatever it had (#332).

    Whole-document: a category left out, or sent as ``null``, inherits the
    platform default. A value outside the platform bounds is refused with 422
    naming them, never clamped.
    """

    # Strict: ``true`` or ``"30"`` is a client bug, not a number of days, and a
    # coerced 1 would be a one-day window nobody asked for.
    overrides: dict[str, StrictInt | None] = Field(default_factory=dict)
    note: str = Field(default="", max_length=500)


class LegalHoldRequest(BaseModel):
    """Why the tenant is on hold. Required: a hold nobody can explain is one
    nobody dares release."""

    reason: str = Field(min_length=1, max_length=1000)


class SuspendTenantRequest(BaseModel):
    """Why the tenant is being suspended (#325), and whether its credentials go.

    ``revoke_credentials`` is on by default: the tenant's provisioning keys and
    service tokens are revoked and stay revoked after a resume. Off keeps them
    for a short suspension — they are refused by the status gate on every
    request either way.
    """

    reason: str = Field(min_length=1, max_length=1000)
    revoke_credentials: bool = True


class TenantDeletionRequest(BaseModel):
    """Step one of a tenant's deletion (#325). ``confirm`` is the tenant id,
    typed: the API refuses anything else, whatever the console did."""

    confirm: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=1000)


class TenantDeletionApproval(BaseModel):
    """Step two: start the purge. The tenant id typed again, by the approver."""

    confirm: str = Field(min_length=1, max_length=64)


class TenantDeletionStepInfo(BaseModel):
    """One store of a purge: where it is, how often it was tried, what it removed."""

    step: str
    position: int
    state: Literal["pending", "running", "waiting", "failed", "done", "skipped"]
    attempts: int = 0
    started_at: str | None = None
    finished_at: str | None = None
    #: The last failure, or why the step is waiting or was skipped.
    last_error: str | None = None
    counts: dict[str, Any] = Field(default_factory=dict)


class TenantDeletionInfo(BaseModel):
    """One entry of the deletion journal (#325). A ``completed`` one carries the
    tombstone in ``outcome``: counts per store, nothing the tenant wrote."""

    deletion_id: str
    tenant_id: str
    state: Literal["pending", "cancelled", "purging", "blocked", "completed"]
    reason: str
    requested_by: str
    requested_at: str | None = None
    #: The end of the grace period; the purge cannot be approved before it.
    purge_after: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None
    cancelled_by: str | None = None
    cancelled_at: str | None = None
    completed_at: str | None = None
    attempts: int = 0
    last_error: str | None = None
    next_attempt_at: str | None = None
    outcome: dict[str, Any] | None = None
    steps: list[TenantDeletionStepInfo] = Field(default_factory=list)


class TenantLifecycleInfo(BaseModel):
    """A tenant's status, why, its legal hold and its deletion, for a platform
    admin (#325). ``status`` is ``deleted`` for an id the journal says was
    purged; ``cut`` is what a suspension or deletion request just revoked."""

    tenant_id: str
    name: str | None = None
    status: Literal["active", "suspended", "pending_deletion", "deleting", "deleted"]
    status_reason: str | None = None
    status_changed_at: str | None = None
    status_changed_by: str | None = None
    legal_hold: LegalHoldInfo | None = None
    deletion: TenantDeletionInfo | None = None
    history: list[TenantDeletionInfo] = Field(default_factory=list)
    grace_days: int = 0
    two_person: bool = True
    cut: dict[str, Any] | None = None


class EndpointAgentPolicyRequest(BaseModel):
    """What an operator wants one endpoint agent, or all of them, to do (#358).

    ``settings`` carries only the knobs that are safe to decide centrally —
    collection intervals, request timeout, spool size and log level. It cannot
    carry ``server_url``, the provisioning key or ``allow_plain_http``: an
    agent that can be told where to report is an agent that can be told to
    report somewhere else, and this is the channel an attacker who reached the
    API would use to say it. The service refuses an unknown key rather than
    dropping it, so an operator never believes they moved a fleet that did not
    move.
    """

    settings: dict[str, Any] = Field(default_factory=dict)
    #: The build the agent should be running. Acted on only when a matching
    #: build has been uploaded for the platform the agent reports; otherwise
    #: the agent is told nothing and the heartbeat says why.
    desired_version: str | None = Field(default=None, max_length=64)


class EndpointAgentPolicyInfo(BaseModel):
    policy_id: str
    tenant_id: str
    #: ``None`` is the tenant-wide default that every agent inherits.
    agent_id: str | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    desired_version: str | None = None
    #: Incremented on every write. The agent reports the revision it has
    #: applied, which is what keeps a policy from being re-applied and
    #: re-logged on every heartbeat.
    revision: int = 1
    updated_at: str | None = None
    updated_by: str | None = None


class EndpointAgentReleaseInfo(BaseModel):
    """One stored build of the endpoint agent, without its bytes."""

    version: str
    #: Target triple, e.g. ``x86_64-pc-windows-msvc``.
    platform: str
    package_kind: Literal["binary", "deb", "rpm", "msi", "pkg"] = "binary"
    #: Computed by the API from the stored bytes, never accepted from the
    #: uploader: this is what an endpoint verifies a download against before
    #: executing it.
    sha256: str
    size_bytes: int
    signed_manifest: dict[str, Any] | None = None
    notes: str | None = None
    uploaded_at: str | None = None
    uploaded_by: str | None = None


class AssetServiceInfo(BaseModel):
    """One listener a scan fingerprinted on an asset (docs/retro-cve-matching.md).

    ``match_status`` is what the retro matcher concluded about it: ``matched``
    (it could ask), or why it could not — ``unknown_product``, ``no_version``,
    ``lookalike`` (the banner names a fork, e.g. Valkey answering as Redis),
    ``too_old`` — so an empty CVE list is never read as "clean" when it means
    "not assessable". ``possible_cves`` are the NVD hits a visible distribution
    may have backported; they are deliberately not tracked findings.
    """

    id: int
    asset_id: str
    host: str = ""
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    cpe: list[str] = Field(default_factory=list)
    distro: str = ""
    distro_revision: str = ""
    source: str = ""
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    last_run_id: str | None = None
    fingerprint_changed_at: str | None = None
    matched_dataset_version: str | None = None
    matched_at: str | None = None
    match_status: str | None = None
    match_counts: dict[str, int] = Field(default_factory=dict)
    possible_cves: list[dict[str, Any]] = Field(default_factory=list)


class CpeRangeDatasetStatus(BaseModel):
    """Provenance of the NVD CPE-range dataset the retro matcher reads."""

    path: str
    present: bool = False
    source: str | None = None
    updated: str | None = None
    marker: str | None = None
    products: int = 0
    statements: int = 0
    error: str | None = None


class RetroMatchStatus(BaseModel):
    """What the retro matcher knows and has done for the caller's tenant."""

    enabled: bool = True
    worker_running: bool = False
    dataset: CpeRangeDatasetStatus
    # The version listeners are matched against: the NVD marker joined with a
    # digest of the advisory feeds. ``None`` when there is no dataset to match.
    dataset_version: str | None = None
    services_total: int = 0
    # Not yet matched against ``dataset_version``.
    services_pending: int = 0
    services_assessed: int = 0
    # Open retro findings by confidence.
    open_findings: dict[str, int] = Field(default_factory=dict)
    possible_matches: int = 0
    last_run_at: str | None = None
    last_dataset_version: str | None = None
    findings_created: int = 0
    events_published: int = 0
    events_summarised: int = 0
    last_stats: dict[str, Any] = Field(default_factory=dict)
    refresh_requested_at: str | None = None
    refresh_requested_by: str | None = None


class RetroMatchRefreshResult(BaseModel):
    """``POST /retro-match/refresh``: listeners put back on the queue."""

    queued: int = 0
    worker_running: bool = False


class AssetConnectorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_url: str = Field(max_length=2048)
    table: str = Field(default="cmdb_ci_computer", min_length=1, max_length=100)
    field_mapping: dict[str, str] = Field(max_length=32)
    token: str | None = Field(default=None, min_length=1, max_length=4096, pattern=r"^[^\r\n]+$")
    enabled: bool = False
    interval_seconds: int = Field(default=3600, ge=300, le=604800)


class AssetConnectorRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dry_run: bool = True
