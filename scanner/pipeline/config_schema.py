from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from scanner.pipeline.pulse_plugin_content import MAX_SOURCES, PulsePluginSource


#: One DNS label. Guards config values that are interpolated into a query name
#: and handed to an external tool (currently mail_posture.dkim_selectors).
_DNS_LABEL_RE = re.compile(r"^[a-z0-9-]{1,63}$")

#: ``nuclei.interactsh_server``: a hostname with an optional http(s) scheme
#: and an optional trailing slash, nothing more (see NucleiConfig).
_INTERACTSH_SERVER_RE = re.compile(
    r"(?:(?P<scheme>https?)://)?"
    r"(?P<host>[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)"
    r"/?",
    re.IGNORECASE,
)

#: ``nuclei.template_ids``: one nuclei template id, as nuclei-templates spells
#: them (``CVE-2021-44228``, ``apache-detect``, ``tech-detect``). The value is
#: an argv element on a sensor, and it crosses the platform-to-sensor trust
#: boundary in the job's config overlay, so anything outside this alphabet --
#: a comma that would turn one id into two, a ``*`` that nuclei reads as a
#: wildcard, a path, a leading dash -- is refused rather than passed on.
NUCLEI_TEMPLATE_ID_RE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,199}")

#: How many template ids one run may pin. A verification re-checks one finding,
#: which a handful of templates detected; a list longer than this is not that.
MAX_NUCLEI_TEMPLATE_IDS = 64


def normalize_resolver(value: str) -> str:
    """One DNS resolver in the form dnsx's ``-r`` takes: ``ip:port``.

    Accepts an IP literal with or without a port (``10.0.0.53``,
    ``10.0.0.53:5353``, ``fd00::53``, ``[fd00::53]:5353``); the port defaults
    to 53. IPv6 always comes back bracketed: dnsx appends ``:53`` only to a
    value without a colon, so a bare IPv6 literal would reach it unported and
    ambiguous. Names are refused -- a resolver that has to be resolved first
    needs a resolver of its own.
    """
    raw = str(value).strip()
    host, port_text = raw, None
    if raw.startswith("["):
        host, sep, rest = raw[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"malformed resolver {value!r}")
        if rest:
            port_text = rest[1:]
    elif raw.count(":") == 1:
        host, _, port_text = raw.partition(":")
    address = ipaddress.ip_address(host)
    port = 53
    if port_text is not None:
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ValueError(f"resolver {value!r} has an invalid port")
        port = int(port_text)
    if address.version == 6:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


class RemovedNmapSettingError(ValueError):
    """A setting that only the removed Nmap stage understood (#548).

    Pydantic ignores unknown keys, so without these checks an old config would
    load, run on Pulse, and look as if ``nmap_timing: T2`` or ``backend: nmap``
    had been honoured. Each message names what to use instead.
    """


_MIGRATION_DOC = "docs/nmap-migration.md"


def _removed(key: str, instead: str) -> RemovedNmapSettingError:
    return RemovedNmapSettingError(
        f"{key} is no longer supported: the Nmap stage was removed (#548). {instead} ({_MIGRATION_DOC})"
    )


def _reject_removed_top_level_keys(data: object) -> object:
    if isinstance(data, dict) and "nse_profiles" in data:
        raise _removed(
            "nse_profiles",
            "Delete the section: there are no NSE scripts to select any more. "
            "Pulse plugins (service_probe.pulse.plugins) and Nuclei network templates "
            "cover what was kept",
        )
    return data


def _reject_removed_runtime_keys(data: object) -> object:
    if not isinstance(data, dict):
        return data
    for key, instead in (
        ("nse_concurrency", "Use profiles.<mode>.pulse.concurrency / host_parallel"),
        ("nse_max_rate", "Use profiles.<mode>.pulse.rate"),
        ("nse_hosts_per_scan", "Use service_probe.pulse.chunk_hosts"),
    ):
        if key in data:
            raise _removed(f"runtime.{key}", instead)
    return data


def _reject_removed_profile_keys(data: object) -> object:
    if not isinstance(data, dict):
        return data
    for key, instead in (
        (
            "nmap_timing",
            "Set profiles.<mode>.pulse.rate and pulse.concurrency instead (the shipped "
            "safe/balanced/fast profiles use 500/300, 2000/800 and 5000/1200; docs/nmap-migration.md)",
        ),
        ("nse_profile", "Delete the key: profiles no longer select an NSE script set"),
        ("nse_concurrency", "Use profiles.<mode>.pulse.concurrency / host_parallel"),
        ("nse_max_rate", "Use profiles.<mode>.pulse.rate"),
    ):
        if key in data:
            raise _removed(f"profiles.<mode>.{key}", instead)
    backend = data.get("service_backend")
    if backend is not None and backend != "pulse":
        raise _removed(
            f"profiles.<mode>.service_backend: {backend}",
            "Delete the key or set it to 'pulse'",
        )
    return data


def _reject_removed_service_probe_keys(data: object) -> object:
    if not isinstance(data, dict):
        return data
    backend = data.get("backend")
    if backend is not None and backend != "pulse":
        raise _removed(
            f"service_probe.backend: {backend}",
            "Use 'pulse' (the default) or delete the key",
        )
    if "shadow" in data:
        raise _removed(
            "service_probe.shadow",
            "Delete the key: with no Nmap run there is nothing to compare Pulse against",
        )
    return data


class RuntimeConfig(BaseModel):
    _reject_removed = model_validator(mode="before")(_reject_removed_runtime_keys)

    mode: Literal["safe", "balanced", "fast"] = "balanced"
    output_dir: str = "scanner/output"
    state_dir: str = "scanner/state"
    logs_dir: str = ""
    retries: int = Field(default=2, ge=0, le=10)
    timeout_seconds: int = Field(default=1800, ge=30, le=86400)
    # Wall-clock cap for one Pulse service-probe invocation. The ``nse_`` name is
    # historical (it bounded the Nmap NSE stage); renaming it would break every
    # config and console override that sets it.
    nse_timeout_seconds: int = Field(default=600, ge=30, le=600)
    discover_concurrency: int = Field(default=1, ge=1, le=32)
    ports_concurrency: int = Field(default=1, ge=1, le=32)
    # Packets per second aimed at any *single* host, as opposed to the
    # per-batch budgets in ``profiles.<mode>.discover_rate`` / ``port_rate``.
    # Normally None (the batch budget is the only one) and set by a tenant
    # scan policy (#362): naabu's ``-rate`` is a budget for the whole batch, so
    # a batch that is one device hands that entire budget to that device, and
    # the discovery and port stages hold it to this instead.
    per_host_rate: int | None = Field(default=None, ge=1, le=100_000)
    # Skip the service-probe stage (L1 scan: discover + ports + reports only).
    # Re-run with --resume to enrich. The name predates Pulse and is kept: the
    # API, schedules and agents all carry it.
    skip_nse: bool = False
    keep_intermediate: bool = True
    per_run_output: bool = True
    log_max_bytes: int = Field(default=10_485_760, ge=1024)  # 10 MiB
    log_backup_count: int = Field(default=5, ge=1, le=100)

    @model_validator(mode="after")
    def default_logs_dir(self) -> RuntimeConfig:
        if not self.logs_dir:
            self.logs_dir = f"{self.output_dir}/logs"
        return self


class DnsConfig(BaseModel):
    """The resolvers passed to nuclei and every dnsx run: resolve, discover-hostnames,
    domain_monitor, dns_hygiene and mail_posture (the AXFR probe dials the
    zone's own nameserver and is the one exception).

    Empty means what libc would ask, read from ``/etc/resolv.conf`` at each
    dnsx run: the first ``nameserver`` (the first three under ``options
    rotate``), or 127.0.0.1 when there is none -- see
    ``dnsx.system_resolvers``. That has to be spelled out: dnsx 1.2.3 never
    reads ``/etc/resolv.conf`` and, without ``-r``, asks eight public resolvers
    (Cloudflare, Google, Quad9, OpenDNS) directly, which misses split-horizon
    names, finds nothing where outbound UDP 53 is blocked, and hands every
    target name to those operators.

    dnsx spreads its queries round-robin over every entry; this is not a
    primary/fallback list, so list only resolvers that give the same answers.
    Config file only, like ``org_profile.dns_hygiene.axfr_probe``: which
    resolver can see which names is a fact about the sensor's network, and the
    API's overrides are installation-wide.
    """

    resolvers: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("resolvers")
    @classmethod
    def validate_resolvers(cls, resolvers: list[str]) -> list[str]:
        normalized: list[str] = []
        for raw in resolvers:
            try:
                value = normalize_resolver(raw)
            except ValueError as exc:
                raise ValueError(
                    f"dns.resolvers entry {raw!r} is not an IP address with an optional port"
                ) from exc
            if value not in normalized:
                normalized.append(value)
        return normalized


def _reject_nmap_os_mode(value: object) -> object:
    """Map the removed ``auto`` OS engine to ``sinfp``; reject ``nmap``.

    Both make Pulse read ``nmap-os-db`` from the host's Nmap install, which is
    NPSL-licensed data we do not ship or depend on (ADR 0002, #543). ``auto``
    was the shipped default and already meant "sinfp first", so configs copied
    from an older release keep loading; ``nmap`` asked for exactly that data.
    """
    if value == "auto":
        logging.warning("os_mode 'auto' is deprecated and runs as 'sinfp'; set os_mode: sinfp")
        return "sinfp"
    if value == "nmap":
        raise ValueError(f"os_mode {value!r} is no longer supported; replace it with 'sinfp'")
    return value


class ProfilePulseConfig(BaseModel):
    """Optional per-speed-profile Pulse knobs (override ``service_probe.pulse``).

    Only non-None fields replace the global PulseProbeConfig for that run.
    """

    concurrency: int | None = Field(default=None, ge=1, le=10_000)
    rate: int | None = Field(default=None, ge=0, le=100_000)
    adaptive: bool | None = None
    host_parallel: int | None = Field(default=None, ge=0, le=256)
    timeout_ms: int | None = Field(default=None, ge=50, le=60_000)
    banner: bool | None = None
    os_detect: bool | None = None
    os_mode: Literal["sinfp"] | None = None
    _check_os_mode = field_validator("os_mode", mode="before")(_reject_nmap_os_mode)
    cve: bool | None = None
    cve_online: bool | None = None
    syn: bool | None = None
    max_hosts: int | None = Field(default=None, ge=1, le=1_000_000)
    chunk_hosts: int | None = Field(default=None, ge=1, le=4096)
    chunk_concurrency: int | None = Field(default=None, ge=1, le=8)
    enrich_concurrency: int | None = Field(default=None, ge=1, le=64)
    retry_settle_seconds: int | None = Field(default=None, ge=0, le=600)
    # S5 / FTT-057: optional per-profile JARM gate (mirrors PulseProbeConfig.jarm).
    jarm: bool | None = None
    plugins: bool | None = None


class ProfileNucleiConfig(BaseModel):
    """Optional per-speed-profile nuclei knobs (override the global ``nuclei``).

    Same shape and merge rule as ProfilePulseConfig: only non-None fields
    replace the global NucleiConfig for that run. Exists because nuclei is by
    far the longest stage once ports are actually found — ~8.9k templates
    against every discovered web endpoint — so the speed profile has to be able
    to reach it, not just discovery and port scanning.
    """

    severities: list[str] | None = None
    tags: list[str] | None = None
    exclude_tags: list[str] | None = None
    custom_templates_dir: str | None = None
    max_targets: int | None = Field(default=None, ge=1, le=50_000)
    concurrency: int | None = Field(default=None, ge=1, le=100)
    rate_limit: int | None = Field(default=None, ge=1, le=10_000)
    timeout_seconds: int | None = Field(default=None, ge=1, le=60)
    retries: int | None = Field(default=None, ge=0, le=5)
    overall_timeout_seconds: int | None = Field(default=None, ge=60, le=7200)


#: Values naabu's ``-top-ports`` accepts, verbatim (naabu 2.6.1:
#: ``-top-ports, -tp string  top ports to scan (default 100) [full,100,1000]``).
#: It is a named port-set selector, not a count: anything else -- 500, 200 --
#: makes naabu abort with "could not parse ports: invalid top ports option"
#: before scanning a single host, so every port batch of the run fails. The
#: config has to reject those up front rather than validate cleanly and let the
#: port stage die on each batch. ``full`` is deliberately not offered here: the
#: field is consumed as an int throughout (``ports.py``, the config API, the
#: web configurator), and an all-65535-port scan is already reachable through
#: ``ports.custom_ports_file`` (``1-65535``), which naabu takes via ``-p``.
NaabuTopPorts = Literal[100, 1000]


class ProfileConfig(BaseModel):
    _reject_removed = model_validator(mode="before")(_reject_removed_profile_keys)

    discover_rate: int = Field(ge=1, le=100_000)
    port_rate: int = Field(ge=1, le=100_000)
    top_ports: NaabuTopPorts
    # Optional per-profile backend (overrides service_probe.backend). Pulse is
    # the only one; ``nmap``/``hybrid`` are refused with the replacement named.
    service_backend: Literal["pulse"] | None = None
    # Phase 4.1: optional Pulse rate/OS knobs for this speed profile.
    pulse: ProfilePulseConfig = Field(default_factory=ProfilePulseConfig)
    # Optional nuclei knobs for this speed profile (see ProfileNucleiConfig).
    nuclei: ProfileNucleiConfig = Field(default_factory=ProfileNucleiConfig)


class BatchingConfig(BaseModel):
    enabled: bool = True
    ipv4_prefix: int = Field(default=20, ge=8, le=30)
    # IPv6 has no broadcast address and even a /64 is far too large to expand.
    # Networks broader than this are split into bounded subnets; if that would
    # create more than max_ipv6_batches the run fails before allocating them.
    ipv6_prefix: int = Field(default=120, ge=64, le=124)
    max_ipv6_batches: int = Field(default=4096, ge=1, le=1_000_000)
    max_targets_per_batch: int = Field(default=4096, ge=1, le=1_000_000)


class AdaptiveDiscoveryConfig(BaseModel):
    enabled: bool = False
    wave2_rate: int | None = Field(default=None, ge=1, le=100_000)
    min_gap: int = Field(default=1, ge=0, le=1_000_000)
    max_gap_hosts: int = Field(default=65536, ge=1, le=1_000_000)
    # Skip wave-2 when coverage already meets this percent (fast profile).
    min_coverage_pct: float | None = Field(default=None, ge=0.0, le=100.0)


class VerifyDiscoveryConfig(BaseModel):
    enabled: bool = False
    rate: int | None = Field(default=None, ge=1, le=100_000)


class IcmpDiscoveryConfig(BaseModel):
    enabled: bool = False
    tool: Literal["fping"] = "fping"
    timeout_ms: int = Field(default=500, ge=50, le=30_000)
    retries: int = Field(default=1, ge=0, le=10)
    # Milliseconds between the packets fping sends (its ``-i``): the pace of
    # the ladder's first step, and the one a scan policy's ``max_discover_rate``
    # is translated into (``scan_policy.apply_policy``). Unset means fping's own
    # 10ms; 1 is the floor because fping refuses anything smaller ("you need
    # -i >= 1", exit 1) and the step reads that empty output as nobody alive.
    period_ms: int | None = Field(default=None, ge=1, le=10_000)


class L2DiscoveryConfig(BaseModel):
    """Opt-in discovery on directly attached IPv4 segments (#364).

    ARP is meaningful only on the sensor's own L2 domain. ``networks`` may
    narrow the in-scope private/link-local IPv4 targets; it can never widen
    scan scope. An empty list derives eligible networks from the run targets.
    The host cap prevents a typo such as ``10.0.0.0/8`` from becoming a raw
    Ethernet broadcast storm wearing a configuration file as a hat.
    """

    enabled: bool = False
    networks: list[str] = Field(default_factory=list)
    interface: str = ""
    mdns: bool = True
    netbios: bool = True
    max_hosts: int = Field(default=4096, ge=1, le=65_536)
    max_rate: int = Field(default=1000, ge=1, le=100_000)
    timeout_seconds: int = Field(default=120, ge=5, le=3600)

    @field_validator("networks")
    @classmethod
    def validate_networks(cls, networks: list[str]) -> list[str]:
        import ipaddress

        normalized: list[str] = []
        for raw in networks:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid L2 discovery network: {raw}") from exc
            if network.version != 4:
                raise ValueError("L2 ARP discovery accepts IPv4 networks only")
            normalized.append(str(network))
        return sorted(set(normalized))


class TcpProbeDiscoveryConfig(BaseModel):
    enabled: bool = False
    ports: list[int] = Field(default_factory=lambda: [80, 443, 22])
    rate: int | None = Field(default=None, ge=1, le=100_000)

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"invalid TCP probe port: {port}")
        if not ports:
            raise ValueError("tcp_probe.ports must not be empty when tcp probe is used")
        return ports


ProbeMethod = Literal["icmp", "tcp", "naabu"]
DiscoveryProfileSetting = Literal["auto", "fast", "balanced", "thorough", "custom"]
NaabuScanType = Literal["auto", "syn", "connect"]
_DEFAULT_PROBE_ORDER: list[ProbeMethod] = ["icmp", "tcp", "naabu"]


class HostnameResolveConfig(BaseModel):
    # Map alive IPs to input FQDNs from dns_resolution.json (resolve stage).
    forward: bool = True
    # PTR lookup via dnsx for alive IPs after discovery.
    reverse: bool = True


class CloudflareDiscoveryConfig(BaseModel):
    """Import DNS records from Cloudflare zones (Phase 5.1). Opt-in; token via env preferred."""

    enabled: bool = False
    # Prefer env OCTO_CLOUDFLARE_API_TOKEN over YAML secrets.
    api_token: str = ""
    # Zone names (example.com) and/or zone IDs. Empty = all zones the token can list.
    zones: list[str] = Field(default_factory=list)
    include_proxied: bool = True
    include_unproxied: bool = True
    # Flag A/AAAA records with proxied=false as potential misconfigurations.
    flag_unproxied_a: bool = True
    timeout_seconds: int = Field(default=30, ge=5, le=300)


class BruteForceSubdomainConfig(BaseModel):
    """Wordlist-based subdomain brute force (Phase 8.2). Opt-in, nested under ct.

    Candidates are generated as ``{word}.{domain}`` and kept only if they
    resolve. Concurrency/candidate caps exist so this stays a good citizen
    against target DNS resolvers rather than a query flood.
    """

    enabled: bool = False
    # Empty = built-in scanner/data/wordlists/subdomains-small.txt.
    wordlist_file: str = ""
    concurrency: int = Field(default=20, ge=1, le=200)
    max_candidates: int = Field(default=2000, ge=1, le=50_000)
    timeout_seconds: int = Field(default=5, ge=1, le=60)


class CertificateTransparencyConfig(BaseModel):
    """Async subdomain discovery: CT logs (Phase 5.2) + passive DNS + brute force (Phase 8.2). Opt-in."""

    enabled: bool = False
    # crtsh/certspotter = CT log APIs; otx = AlienVault OTX passive DNS (keyless).
    providers: list[Literal["crtsh", "certspotter", "otx"]] = Field(
        default_factory=lambda: ["crtsh"]
    )
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    max_subdomains: int = Field(default=5000, ge=1, le=100_000)
    timeout_seconds: int = Field(default=45, ge=5, le=300)
    brute_force: BruteForceSubdomainConfig = Field(default_factory=BruteForceSubdomainConfig)

    @field_validator("providers")
    @classmethod
    def validate_providers(cls, providers: list[str]) -> list[str]:
        if not providers:
            raise ValueError("ct.providers must not be empty when CT is configured")
        return providers


class AsnDiscoveryConfig(BaseModel):
    """ASN / BGP org mapping (Phase 8.1): seed domain -> resolved IP -> ASN ->
    announced prefixes, via RIPEstat's free keyless API. Opt-in.

    SAFETY: an ASN can cover far more than one organization's infrastructure
    (shared hosting, CDNs). max_total_ips hard-caps how many IPs from
    announced prefixes get merged into scan scope; results past the cap are
    dropped and the run is flagged "truncated" rather than silently scoped up.
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    max_total_ips: int = Field(default=4096, ge=1, le=1_000_000)
    timeout_seconds: int = Field(default=15, ge=5, le=120)


class CloudDiscoveryConfig(BaseModel):
    """Cloud storage bucket enumeration (Phase 8.3). Opt-in.

    SAFETY: hits live third-party cloud infrastructure (AWS/Google/Microsoft
    endpoints, not the target's own hosts) once per generated candidate x
    provider. max_candidates and concurrency are deliberately more
    conservative than ct.brute_force's DNS-query defaults, since shared
    cloud-provider endpoints may rate-limit or flag abuse. Findings are
    reported only -- never merged into scan scope (a discovered bucket is a
    finding, not a port-scan target).
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    # azure is best-effort (two-level namespace, GET-only list API) -- opt-in-within-opt-in.
    providers: list[Literal["s3", "gcs", "azure"]] = Field(default_factory=lambda: ["s3", "gcs"])
    # Empty = built-in scanner/data/wordlists/bucket-names-small.txt.
    wordlist_file: str = ""
    concurrency: int = Field(default=10, ge=1, le=50)
    max_candidates: int = Field(default=500, ge=1, le=5_000)
    timeout_seconds: int = Field(default=8, ge=1, le=30)
    # Azure only: container-name guesses per resolved storage account (kept
    # small -- account x container is a compounding candidate space).
    azure_container_probes: int = Field(default=10, ge=1, le=50)

    @field_validator("providers")
    @classmethod
    def validate_providers(cls, providers: list[str]) -> list[str]:
        if not providers:
            raise ValueError("cloud.providers must not be empty when cloud discovery is configured")
        return providers


class DomainMonitorConfig(BaseModel):
    """Typosquat / domain monitoring (Phase 8.4). Opt-in.

    Two independent sub-checks, each individually toggleable:

    - typosquat_enabled: generate look-alike candidates of the seed domains
      (omission, transposition, keyboard-adjacent substitution, doubling,
      homoglyph substitution, TLD swap) and DNS-resolve them (A/AAAA only,
      passive -- same risk class as ct.brute_force). A candidate that
      resolves is reported as a finding; it is never merged into scan scope.
    - dangling_cname_enabled: for the org's own in-scope FQDNs, resolve the
      CNAME chain and judge it against the takeover catalogue
      (``scanner/pipeline/takeover_fingerprints.json``): a confirmed
      takeover, a heuristic one, or a CNAME into an unregistered domain.

    takeover_http_confirm: confirm a candidate whose name resolves by one
    bounded GET per scheme to that name, matched against the provider's
    unclaimed-resource fingerprint. Off, such candidates are listed as
    unconfirmed and not reported. The tenant scan policy's
    ``skip_service_probe`` turns it off and ``max_host_concurrency`` caps
    ``takeover_http_concurrency``; neither can turn it back on or raise it.
    ``takeover_http_max_targets`` caps how many names one run probes.

    max_candidates caps typosquat candidates generated per seed domain
    (round-robin across generator classes, like cloud_discovery's
    max_candidates).
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    typosquat_enabled: bool = True
    dangling_cname_enabled: bool = True
    max_candidates: int = Field(default=150, ge=1, le=2_000)
    concurrency: int = Field(default=10, ge=1, le=50)
    timeout_seconds: int = Field(default=15, ge=5, le=120)
    retries: int = Field(default=1, ge=0, le=5)
    takeover_http_confirm: bool = True
    takeover_http_concurrency: int = Field(default=5, ge=1, le=20)
    takeover_http_timeout_seconds: int = Field(default=10, ge=2, le=60)
    takeover_http_max_targets: int = Field(default=200, ge=1, le=2_000)


class DeltaDiscoveryConfig(BaseModel):
    enabled: bool = False
    previous_run_dir: str = ""
    refresh_rate: float = Field(default=0.1, ge=0.0, le=1.0)
    refresh_seed: int = Field(default=0, ge=0)


class DiscoveryConfig(BaseModel):
    source: Literal["naabu"] = "naabu"
    # auto: derive from runtime.mode (safe→thorough, balanced→balanced, fast→fast)
    profile: DiscoveryProfileSetting = "auto"
    skip_discovery: bool = False
    # Skip hosts already found alive in earlier discover batches (overlapping batches only).
    skip_known_alive: bool = True
    # Parallel discover when batches do not share IPs (e.g. /22 split into /24).
    disjoint_batches: bool = True
    adaptive: AdaptiveDiscoveryConfig = Field(default_factory=AdaptiveDiscoveryConfig)
    exclude_alive: list[str] = Field(default_factory=list)
    exclude_last_octets: list[int] = Field(default_factory=list)
    verify: VerifyDiscoveryConfig = Field(default_factory=VerifyDiscoveryConfig)
    icmp: IcmpDiscoveryConfig = Field(default_factory=IcmpDiscoveryConfig)
    l2: L2DiscoveryConfig = Field(default_factory=L2DiscoveryConfig)
    tcp_probe: TcpProbeDiscoveryConfig = Field(default_factory=TcpProbeDiscoveryConfig)
    probe_order: list[ProbeMethod] = Field(default_factory=lambda: list(_DEFAULT_PROBE_ORDER))
    hostnames: HostnameResolveConfig = Field(default_factory=HostnameResolveConfig)
    cloudflare: CloudflareDiscoveryConfig = Field(default_factory=CloudflareDiscoveryConfig)
    ct: CertificateTransparencyConfig = Field(default_factory=CertificateTransparencyConfig)
    asn: AsnDiscoveryConfig = Field(default_factory=AsnDiscoveryConfig)
    cloud: CloudDiscoveryConfig = Field(default_factory=CloudDiscoveryConfig)
    domain_monitor: DomainMonitorConfig = Field(default_factory=DomainMonitorConfig)
    seed_alive_file: str = ""
    delta: DeltaDiscoveryConfig = Field(default_factory=DeltaDiscoveryConfig)

    @field_validator("probe_order")
    @classmethod
    def validate_probe_order(cls, order: list[str]) -> list[str]:
        if not order:
            raise ValueError("probe_order must not be empty")
        allowed = set(_DEFAULT_PROBE_ORDER)
        for step in order:
            if step not in allowed:
                raise ValueError(f"unsupported probe_order step: {step}")
        return order


class PortsConfig(BaseModel):
    source: Literal["naabu"] = "naabu"
    protocol: Literal["tcp", "udp", "tcp_udp"] = "tcp"
    custom_ports_file: str = "scanner/inputs/ports.txt"
    custom_udp_ports_file: str = "scanner/inputs/ports_udp.txt"
    top_udp_ports: int = Field(default=100, ge=1, le=65535)
    udp_probes: bool = True
    # Ports no scan of this installation may send a packet to (#362). Empty by
    # default; a tenant's scan policy fills it with the fieldbus ports of its
    # OT profile, and the value is unioned rather than replaced, so a local
    # exclusion survives the policy. Passed to naabu as ``-exclude-ports``,
    # which it applies on top of whatever ``-p``/``-top-ports`` selected — so
    # an excluded port stays unscanned even when a custom port file names it.
    exclude_ports: list[int] = Field(default_factory=list)
    # S5 / FTT-057: when true and a previous run's open_ports.txt exists, the
    # ports stage scans historical opens ∪ curated top-N instead of widening
    # to 1–1024. Operator custom_ports_file still wins. Inventory intent
    # forces this on; assessment intents leave it off (top_ports / custom).
    heuristic_union: bool = False
    # naabu's own -s default is "c" (CONNECT) -- it never probes for privileges,
    # so leaving the flag off means the CAP_NET_RAW the images grant naabu
    # (setcap in the Dockerfiles, capabilities.add in the manifests) is paid for
    # and never used. "auto" tries SYN and falls back to CONNECT once, per run,
    # if naabu cannot raise the capability.
    scan_type: NaabuScanType = "auto"


class PulseProbeConfig(BaseModel):
    """Pulse CLI settings (https://github.com/onixus/GenDec)."""

    bin: str = ""  # empty → OCTO_PULSE_BIN or PATH
    concurrency: int = Field(default=500, ge=1, le=10_000)
    rate: int = Field(default=2000, ge=0, le=100_000)
    adaptive: bool = True
    host_parallel: int = Field(default=8, ge=0, le=256)
    timeout_ms: int = Field(default=800, ge=50, le=60_000)
    banner: bool = True
    os_detect: bool = True
    os_mode: Literal["sinfp"] = "sinfp"
    _check_os_mode = field_validator("os_mode", mode="before")(_reject_nmap_os_mode)
    cve: bool = True
    cve_online: bool = False
    syn: bool = False
    max_hosts: int = Field(default=65536, ge=1, le=1_000_000)
    chunk_hosts: int = Field(default=64, ge=1, le=4096)
    # How many Pulse chunk subprocesses may run at once (FTT-PULSE-2026-052 S3).
    # 1 keeps the historical serial adapter; higher values overlap chunks whose
    # host sets are disjoint by construction of ``plan_tcp_probe``.
    chunk_concurrency: int = Field(default=1, ge=1, le=8)
    # Forwarded to Pulse ``--enrich-concurrency`` (GenDec S1). 1 = serial TLS
    # enrichment inside each chunk process.
    enrich_concurrency: int = Field(default=1, ge=1, le=64)
    # The ports stage hands over the instant its last naabu batch returns, so the
    # probe can land while the path is still saturated by that burst: every
    # connect fails, the chunk reads as all-closed, and pulse writes that zero to
    # its checkpoint as "status: done". Pause and re-probe once when a chunk
    # contradicts the open ports naabu just proved. 0 disables the retry.
    retry_settle_seconds: int = Field(default=15, ge=0, le=600)
    # S5 / FTT-057: request JARM fingerprints. Pulse currently fingerprints as
    # part of TLS probing when the stage runs; the adapter records the flag and
    # passes ``--jarm`` only when the binary advertises it. Speed intents force
    # false; heavy intents / explicit overlay force true.
    jarm: bool = True
    # Rhai plugins passed to Pulse with --script-dir (docs/pulse-plugins.md):
    # what is left of NSE ``default,safe`` that Pulse's sandbox can do -- weak
    # SSH algorithms, anonymous FTP, services that cannot start TLS. They open
    # their own connections to the open ports, outside --rate, so the scan
    # policy turns them off under a per-host rate ceiling
    # (scan_policy.apply_policy). Only used when Pulse is the report backend
    # (always, now).
    #
    # The scripts are git content, not image layers. Empty ``plugins_dir``
    # means ``OCTO_PULSE_PLUGINS_DIR``, else the checkout under
    # ``scanner/pipeline/pulse_data/plugins`` when those files are present,
    # else ``/var/lib/shapoclyack/pulse-plugins``. ``plugin_sources`` is the
    # list ``scripts/fetch-pulse-plugins.sh`` installs. A branch or tag needs
    # a full 40-character ``commit``; a ref that is that commit is checked
    # after fetch. The fetch refuses a mutable ref unless
    # ``SHAPO_PULSE_ALLOW_MUTABLE_REFS`` is exactly ``1`` (local development).
    # When the list is non-empty a run refuses a directory whose receipt is a
    # different set, and protected mode also refuses a source with no pin.
    # Neither field is a per-profile override: a speed profile must not point
    # the sensor at another repository.
    plugins: bool = True
    plugins_dir: str = Field(default="", max_length=4096)
    plugin_sources: list[PulsePluginSource] = Field(default_factory=list, max_length=MAX_SOURCES)

    @field_validator("plugins_dir")
    @classmethod
    def _plugins_dir(cls, value: str) -> str:
        if any(char in value for char in "\x00\r\n"):
            raise ValueError("plugins_dir must be a single path")
        return value

    @model_validator(mode="after")
    def _unique_plugin_sources(self) -> PulseProbeConfig:
        names = [source.name for source in self.plugin_sources]
        if len(names) != len(set(names)):
            raise ValueError("plugin source names must be unique")
        return self


class ServiceProbeConfig(BaseModel):
    """Service/OS enrichment after open ports are known.

    ``pulse`` is the only backend. The Nmap stage was removed (#548,
    docs/nmap-migration.md): ``backend: nmap|hybrid``, ``shadow`` and the env
    ``OCTO_SERVICE_BACKEND=nmap|hybrid`` / ``OCTO_PULSE_SHADOW`` are refused at
    load time, not ignored.

    Per-speed-profile overrides: ``profiles.<mode>.pulse.*``.
    """

    _reject_removed = model_validator(mode="before")(_reject_removed_service_probe_keys)

    backend: Literal["pulse"] = "pulse"
    pulse: PulseProbeConfig = Field(default_factory=PulseProbeConfig)


def merge_pulse_config(
    base: PulseProbeConfig,
    override: ProfilePulseConfig | None,
) -> PulseProbeConfig:
    """Apply non-None profile.pulse fields onto global service_probe.pulse."""
    if override is None:
        return base
    data = base.model_dump()
    for key, value in override.model_dump(exclude_none=True).items():
        data[key] = value
    return PulseProbeConfig.model_validate(data)


#: How many custom TCP ports may be folded into the web-port lists (see
#: ``extend_web_ports_with_custom``). The fold exists for a hand-picked port
#: list -- ``-p 9000,7443``, an app on a nonstandard port the operator knows
#: about -- where every named port is worth an http+https probe. It must not
#: fire for a sweep: ``ports.custom_ports_file`` is the documented way to scan
#: all 65535 ports (see ``NaabuTopPorts``), and folding *that* in would make
#: every open port of every host two web candidates, so the stages' own
#: ``max_targets`` caps (nuclei 1000, screenshots 50) get spent on ssh and smb
#: before the real 80/443 of the later hosts is ever reached -- a scan that
#: covers less than it does today. Past this many ports the list is a sweep,
#: not a selection, and the built-in classification stands on its own.
MAX_CUSTOM_WEB_PORTS = 64


def extend_web_ports_with_custom(
    http_ports: list[int],
    https_ports: list[int],
    custom_ports: set[int],
) -> tuple[list[int], list[int]]:
    """Fold explicitly-scanned custom TCP ports into the web-port classification.

    The web-scanning stages (nuclei, fingerprint, screenshots) only treat an
    open port as an HTTP(S) endpoint when it is in ``http_ports``/
    ``https_ports``. So a scan restricted to custom ports (e.g. ``9000,7443``)
    finds those ports open but never probes them for web CVEs/misconfig -- the
    stage reports ``no_web_ports`` and no vulnerability is found, while the same
    target on the default 80/443 does. This closes that gap: every custom port
    not already classified is added to *both* lists so it is probed as http and
    https (its scheme is unknown), while ports already classified keep their
    single, correct scheme. Returns new sorted lists; inputs are not mutated.

    A custom list longer than ``MAX_CUSTOM_WEB_PORTS`` is a sweep rather than a
    selection and is left alone -- folding it in would cost more coverage than
    it buys (see the constant).
    """
    if len(custom_ports) > MAX_CUSTOM_WEB_PORTS:
        return list(http_ports), list(https_ports)
    known = set(http_ports) | set(https_ports)
    extra = {p for p in custom_ports if p not in known}
    if not extra:
        return list(http_ports), list(https_ports)
    return sorted(set(http_ports) | extra), sorted(set(https_ports) | extra)


def merge_nuclei_config(
    base: NucleiConfig,
    override: ProfileNucleiConfig | None,
) -> NucleiConfig:
    """Apply non-None profile.nuclei fields onto the global nuclei config."""
    if override is None:
        return base
    data = base.model_dump()
    for key, value in override.model_dump(exclude_none=True).items():
        data[key] = value
    return NucleiConfig.model_validate(data)


@dataclass(frozen=True)
class ServiceProbeResolution:
    """Resolved service_probe decision for one pipeline run (see resolve_service_probe_backend)."""

    backend: Literal["pulse"]
    run_pulse: bool
    report_primary_pulse: bool


def check_service_probe_env(env_backend: str, env_shadow: str = "") -> None:
    """Refuse the environment overrides of the removed Nmap backend.

    The environment is the one input the schema never sees:
    ``OCTO_SERVICE_BACKEND`` other than ``pulse`` (``nmap``, ``hybrid``,
    anything unknown) and a truthy ``OCTO_PULSE_SHADOW`` raise
    :class:`RemovedNmapSettingError` instead of quietly running Pulse.
    """
    backend = env_backend.strip().lower()
    if backend and backend != "pulse":
        raise RemovedNmapSettingError(
            f"OCTO_SERVICE_BACKEND={env_backend.strip()!r} is not supported: the Nmap backend "
            "was removed (#548); Pulse is the only service-probe backend. Unset the variable "
            "or set it to 'pulse' (docs/nmap-migration.md)"
        )
    if env_shadow.strip().lower() in ("1", "true", "yes", "on"):
        raise RemovedNmapSettingError(
            "OCTO_PULSE_SHADOW is not supported: the Pulse-vs-Nmap shadow run was removed "
            "(#548) together with Nmap. Unset the variable (docs/nmap-migration.md)"
        )


def resolve_service_probe_backend(
    *,
    env_backend: str,
    env_shadow: str = "",
    skip_nse: bool,
) -> ServiceProbeResolution:
    """Resolve the service-probe stage flags for one run.

    Pulse is the only backend (see :func:`check_service_probe_env` for the
    environment). ``skip_nse`` is the ports-only L1 switch.
    """
    check_service_probe_env(env_backend, env_shadow)
    return ServiceProbeResolution(
        backend="pulse",
        run_pulse=not skip_nse,
        report_primary_pulse=True,
    )


class DiffReportingConfig(BaseModel):
    # Compare current run artifacts against the previous run (hosts/ports/CVEs).
    enabled: bool = True
    previous_run_dir: str = ""
    markdown: bool = True


class ReportingConfig(BaseModel):
    markdown_summary: bool = True
    html_summary: bool = True
    csv_export: bool = True
    json_export: bool = True
    sarif_export: bool = True
    # Business PDF (summary.pdf) for leadership / ticket attachments.
    pdf_summary: bool = True
    pdf_title: str = "Отчёт о проверке безопасности Shapoclyack"
    pdf_org_name: str = ""
    pdf_max_vulnerabilities: int = Field(default=40, ge=1, le=500)
    diff: DiffReportingConfig = Field(default_factory=DiffReportingConfig)


class Cvss4Config(BaseModel):
    enabled: bool = True
    # Local CVE → CVSS v4 JSON map. Refresh with scripts/fetch-cvss4-db.py
    database: str = "scanner/data/cvss4/cvss4.json"
    # NVD API key, raising NVD's rate limit from 5 req/30s to 50 req/30s for
    # scripts/fetch-cvss4-db.py and for pulse's --cve-online lookups. Leave
    # empty to keep using the NVD_API_KEY environment variable, which wins over
    # this value: an operator-set env/Secret should not be silently overridden
    # by a stored config. Never logged, and masked by the config API.
    nvd_api_key: str = ""


class GeoIpConfig(BaseModel):
    enabled: bool = True
    # MaxMind GeoLite2-City.mmdb or JSON overlay (labs/tests). Docker builds
    # bake a real DB-IP City Lite .mmdb at this path (scripts/fetch-enrichment.sh);
    # point at scanner/data/geoip/geoip-overlay.json instead for a small
    # hand-editable lab/test overlay, or fetch MaxMind's GeoLite2-City with
    # scripts/fetch-geoip-db.sh (requires MAXMIND_LICENSE_KEY).
    database: str = "scanner/data/geoip/geoip.mmdb"


class AsnEnrichConfig(BaseModel):
    enabled: bool = True
    # MaxMind GeoLite2-ASN.mmdb / DB-IP ASN Lite .mmdb or JSON overlay (labs/tests).
    # Fetch MMDB with scripts/fetch-asn-db.sh. Per-host ASN/org lookup (offline),
    # distinct from the opt-in scope-expanding asn_discovery stage.
    database: str = "scanner/data/asn/asn-overlay.json"


class EnrichmentConfig(BaseModel):
    cvss4: Cvss4Config = Field(default_factory=Cvss4Config)
    geoip: GeoIpConfig = Field(default_factory=GeoIpConfig)
    asn: AsnEnrichConfig = Field(default_factory=AsnEnrichConfig)


class FingerprintConfig(BaseModel):
    """Tech stack fingerprinting (Phase 9.1). Opt-in.

    Runs against already-discovered open TCP ports (``open_ports.txt``) that
    look like web ports -- no new port scan happens here. One GET per
    candidate endpoint is issued and classified against the built-in web
    technology catalogue (``fingerprint_catalogue.json``; see the
    ``fingerprint.py`` module docstring for the honesty note on scope), which
    also yields the ``exposures`` findings. ``body_max_bytes`` caps how
    much of each response is read (streamed, not buffered fully) and
    ``max_targets`` caps how many endpoints get probed per run -- past the
    cap, remaining endpoints are skipped and the run is flagged "truncated".
    Findings are reported only (``fingerprint.json``) -- never merged into
    scan scope or asset identity.
    """

    enabled: bool = False
    concurrency: int = Field(default=10, ge=1, le=50)
    max_targets: int = Field(default=1000, ge=1, le=50_000)
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    body_max_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    http_ports: list[int] = Field(default_factory=lambda: [80, 8080, 8000, 8008, 8888])
    https_ports: list[int] = Field(default_factory=lambda: [443, 8443])
    # Self-signed/internal certs are common on scanned hosts; TLS posture
    # itself is Phase 9.2's job, not this module's.
    verify_tls: bool = False

    @field_validator("http_ports", "https_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"invalid fingerprint port: {port}")
        return ports


class ReachabilityConfig(BaseModel):
    """Explicit TCP refusal evidence for a verification re-scan (#451).

    Off by default and not an installation setting: a verification job turns
    it on through its config overlay (overlay v2). See
    ``scanner/pipeline/reachability.py``.
    """

    enabled: bool = False
    concurrency: int = Field(default=8, ge=1, le=64)
    attempts: int = Field(default=2, ge=1, le=5)
    timeout_seconds: float = Field(default=3.0, ge=0.5, le=30.0)
    # Seconds between two attempts on one endpoint. A refusal that comes
    # back the same way twice a few seconds apart is less likely to be one
    # transient reset; it is still not proof the host itself answered
    # (reachability.py).
    attempt_interval_seconds: float = Field(default=5.0, ge=0.0, le=60.0)
    max_probes: int = Field(default=256, ge=1, le=4096)


class ScreenshotConfig(BaseModel):
    """Opt-in web screenshot capture via the isolated screenshot-worker.

    Supported only when that worker is deployed and ``SCREENSHOT_WORKER_URL``
    is reachable. Default off. Published scanner images still contain no
    browser; the stage must not launch one. An overlay cannot enable the
    stage on a host whose own file has it off (``config_overlay.py`` ANDs
    the overlay flag with ``host.screenshots.enabled``).

    Same already-open web ports as ``fingerprint.py`` — no new scan. The
    worker redacts obvious credential/PII form fields before returning
    pixels. Retention and operator-only access live in the API.
    """

    enabled: bool = False
    concurrency: int = Field(default=4, ge=1, le=20)
    max_targets: int = Field(default=50, ge=1, le=500)
    timeout_seconds: int = Field(default=15, ge=1, le=60)
    http_ports: list[int] = Field(default_factory=lambda: [80, 8080, 8000, 8008, 8888])
    https_ports: list[int] = Field(default_factory=lambda: [443, 8443])
    verify_tls: bool = False

    @field_validator("http_ports", "https_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"invalid screenshot port: {port}")
        return ports


class NonCveRule(BaseModel):
    """Operator-reviewed inclusion; names survive template upgrades/renames."""
    rule_id: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_.:-]+$")
    issue_type: Literal["misconfiguration", "exposure"] = "misconfiguration"
    remediation: str = Field(min_length=1, max_length=4000)

    @field_validator("remediation")
    @classmethod
    def meaningful_remediation(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("remediation must describe an action")
        return value.strip()


class NucleiConfig(BaseModel):
    """Nuclei template-based vulnerability/misconfig scanning.

    Phase 4.2: **enabled by default** as the web-CVE companion to Pulse
    ``--cve`` (replacing nmap-vulners on the default Pulse path). Stage
    skips cleanly when the binary or ``templates_dir`` is missing (host
    installs without the image bake).

    Runs against already-discovered open web ports (``open_ports.txt``) --
    same candidate-endpoint selection as ``fingerprint.py``, no new port scan.
    Conservative by default: ``severities`` floors matches to
    critical/high/medium, and ``exclude_tags`` drops nuclei's more intrusive
    template categories (active SQLi/RCE-style payloads, fuzzing, DoS) so this
    stays in line with the rest of the pipeline's non-destructive posture --
    widen either list explicitly if a more aggressive scan is wanted.
    CVE-tagged matches (``info.classification.cve-id``) are merged into
    ``vulnerabilities.json`` (feeding CVSS4/EPSS/KEV enrichment, risk scoring,
    and report diffs, tagged ``source: "nuclei"``); non-CVE matches (exposed
    panels, misconfig, tech detection) are reported separately in
    ``nuclei.json``; reviewed ``non_cve_rules`` also enter the common tracker
    (see docs/non-cve-findings.md). ``max_targets`` caps how many endpoints get probed
    per run -- past the cap, remaining endpoints are skipped and the run is
    flagged "truncated".

    ``interactsh_server`` decides out-of-band (OAST) testing. Empty, the
    default, runs nuclei with ``-no-interactsh``: no interactsh server is
    contacted and the templates that need one are not run. Left to itself
    nuclei registers with ProjectDiscovery's public servers (``oast.pro`` and
    five more) and has every scanned host call back to them, so the default
    is off and the only way to turn it on is to name a server the operator
    runs. See ``docs/network-requirements.md``.

    ``template_ids`` pins the run to those templates (nuclei ``-id``) and is
    what a verification re-scan sets: the job re-checking a finding has to
    load the template that found it, whatever that template's severity, so
    while it is non-empty ``severities`` and ``tags`` do not apply.
    ``exclude_tags`` still does -- it is the host's own safety floor, and a
    platform-sent id must not be a way around it. Empty, the default, is the
    ordinary sweep. Each id is checked against ``NUCLEI_TEMPLATE_ID_RE``.

    ``network_templates`` adds a second, separate pass for services that are not
    web (SMB today): the curated ids of ``nuclei_network.NETWORK_RULES``, run
    against ``host:port`` of the endpoints Pulse named as that service. They are
    answers to Nmap's ``vuln``/``safe`` scripts, so they never were in the web
    sweep, which feeds nuclei ``http(s)://`` URLs only. The pass obeys
    ``severities`` and ``exclude_tags`` like the sweep, but through its own
    accounting rather than nuclei's ``-severity``, so an id left out is named in
    ``nuclei.json`` (``coverage.network``). ``tags`` does not apply; a pinned
    (``template_ids``) run does not make the pass. Off: ``false``.
    ``docs/nse-vuln-coverage.md`` has the table.
    """

    enabled: bool = True
    non_cve_rules: dict[str, NonCveRule] = Field(default_factory=dict)
    network_templates: bool = True
    planner_mode: Literal["legacy", "directed"] = "legacy"
    planner_max_templates: int = Field(default=20000, ge=1, le=50000)
    planner_max_processes: int = Field(default=64, ge=1, le=1000)
    planner_min_confidence: int = Field(default=90, ge=0, le=100)
    planner_per_host_timeout_seconds: int = Field(default=1800, ge=1, le=86400)
    planner_per_host_max_processes: int = Field(default=16, ge=1, le=1000)
    templates_dir: str = "/usr/share/nuclei-templates"
    custom_templates_dir: str = ""
    template_ids: list[str] = Field(default_factory=list, max_length=MAX_NUCLEI_TEMPLATE_IDS)
    verification_targets: list[dict[str, Any]] = Field(default_factory=list, max_length=1)
    severities: list[str] = Field(default_factory=lambda: ["critical", "high", "medium"])
    tags: list[str] = Field(default_factory=list)
    exclude_tags: list[str] = Field(default_factory=lambda: ["intrusive", "fuzz", "dos"])
    max_targets: int = Field(default=1000, ge=1, le=50_000)
    concurrency: int = Field(default=10, ge=1, le=100)
    rate_limit: int = Field(default=150, ge=1, le=10_000)
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    retries: int = Field(default=1, ge=0, le=5)
    # nuclei's -max-host-error, passed explicitly: after this many errors a
    # target is dropped from the scan (nuclei raises it to -concurrency when
    # lower). Its own default, 30, spelled out so a nuclei upgrade that
    # changes it does not change which hosts a run quietly stops checking.
    max_host_error: int = Field(default=30, ge=1, le=10_000)
    # Hard cap on the whole nuclei subprocess invocation, independent of
    # per-request timeout_seconds -- mirrors runtime.nse_timeout_seconds'
    # role of bounding one external-tool call regardless of target count.
    # The sweep gets all of it; the network pass (network_templates) shares one
    # stage deadline of this plus 120 s, so the whole stage is bounded by it.
    overall_timeout_seconds: int = Field(default=1800, ge=60, le=7200)
    http_ports: list[int] = Field(default_factory=lambda: [80, 8080, 8000, 8008, 8888])
    https_ports: list[int] = Field(default_factory=lambda: [443, 8443])
    interactsh_server: str = ""

    @field_validator("http_ports", "https_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"invalid nuclei port: {port}")
        return ports

    @field_validator("verification_targets")
    @classmethod
    def validate_verification_targets(cls, values: list[dict[str, Any]]) -> list[dict[str, Any]]:
        from .non_cve_verification import validate_target
        return [validate_target(value) for value in values]

    @field_validator("template_ids")
    @classmethod
    def validate_template_ids(cls, ids: list[str]) -> list[str]:
        """Each id whole and in the template-id alphabet; duplicates dropped.

        Refused rather than filtered: an overlay carrying an id this rejects
        was not built by the platform, and running the rest of the list would
        record a verification that never loaded what it was sent to load.
        """
        out: list[str] = []
        for value in ids:
            if not isinstance(value, str) or NUCLEI_TEMPLATE_ID_RE.fullmatch(value) is None:
                raise ValueError(f"invalid nuclei template id: {value!r}")
            if value not in out:
                out.append(value)
        return out

    @field_validator("interactsh_server")
    @classmethod
    def validate_interactsh_server(cls, value: str) -> str:
        """One domain, optionally with an ``http(s)://`` scheme, nothing else.

        The interactsh client builds every payload as
        ``<correlation-id><nonce>.<server host>``, host taken verbatim from the
        URL. A port would end up inside the hostname a target is asked to
        resolve, and an IP literal would make that hostname meaningless, so
        both are refused here rather than producing OAST templates that can
        never match. A comma list, which nuclei would accept, is refused too:
        the client picks one at random, and "which server did this run use"
        should have one answer.
        """
        value = value.strip()
        if not value:
            return ""
        if "," in value:
            raise ValueError("interactsh_server takes one server, not a list")
        match = _INTERACTSH_SERVER_RE.fullmatch(value)
        if match is None:
            raise ValueError(
                "interactsh_server must be a domain, optionally with http:// or https:// "
                "in front, and nothing else (no port, path or credentials)"
            )
        scheme, host = match.group("scheme"), match.group("host")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # The trailing "/" is dropped because the client appends
            # "/register" and "/poll" to the URL as written.
            return f"{scheme.lower()}://{host}" if scheme else host
        raise ValueError("interactsh_server must be a domain name: payloads are subdomains of it")


class TlsPostureConfig(BaseModel):
    """TLS / certificate posture (Phase 9.2 + Pulse Phase 4). Opt-in.

    Old runs: ``ssl-cert`` / ``ssl-enum-ciphers`` output in ``nmap/tcp/*.xml``
    of a run recorded before the Nmap stage was removed is still read (see
    ``legacy_nmap.py``); nothing writes it any more.

    Sources for a new run, in order:

    1. Pulse ``pulse/tls.json`` (from service_probe Pulse run with ``--cve``)
    2. If missing and ``probe_fallback`` is true, stdlib ``ssl`` handshake
       against ``open_ports`` on ``probe_tls_ports`` (see ``tls_probe.py``).

    ``enumerate_ciphers`` requests Pulse raw ClientHello enumeration (GenDec#34).
    Observed suites are graded A-F; unknown key exchanges retain an upper-bound
    grade. Enumeration is bounded to 30 seconds per endpoint and remains partial
    on inconclusive responses. Off when this section is omitted. Shipped
    ``scanner/config/default.yaml`` and the k8s scanner configs turn both
    switches on because pinned Pulse 1.4.0 supports ``--tls-enum``.
    Certificate and legacy-version probing also remain available.

    ``max_targets`` caps endpoints per run (truncated flag past the cap).
    Findings are reported only (``tls_posture.json``) -- never merged into
    scan scope.

    ``hostname_mismatch`` (P4.1) adds the ``cert_name_mismatch`` finding when
    a certificate's CN/SAN covers none of the FQDNs the scan used to reach the
    endpoint. It needs the forward names in ``hostnames.json`` -- with
    ``discovery.hostnames.forward`` off, or for an IP-only target, there is no
    expected name and the check stays silent (see ``cert_names.py``).

    ``probe_legacy_protocols`` (DQ2) adds two handshakes per probed endpoint,
    pinned to TLS 1.0 and TLS 1.1: a server that also speaks TLS 1.3 never
    shows its legacy versions to a client offering everything. ``chain_trust``
    says where ``cert_untrusted`` is judged: ``public_only`` (default) on
    publicly routable addresses only, unless ``ca_bundle`` is set; ``always``;
    or ``off``. ``ca_bundle`` is a PEM file of the organisation's own CAs,
    trusted in addition to the system store. All three apply to the stdlib
    probe only, and are scanner-config settings: the platform's config overlay
    does not carry them.
    """

    enabled: bool = False
    max_targets: int = Field(default=2000, ge=1, le=50_000)
    expiring_soon_days: int = Field(default=30, ge=1, le=365)
    hostname_mismatch: bool = True
    # Opt-in raw ServerHello enumeration; requires Pulse supporting --tls-enum.
    enumerate_ciphers: bool = False
    # S5 / FTT-057: product gate for JARM (paired with service_probe.pulse.jarm).
    # Speed intents force false; heavy intents force true. Explicit overlay wins.
    jarm: bool = False
    # Stdlib TLS probe when Pulse produced no TLS rows.
    probe_fallback: bool = True
    probe_timeout_seconds: float = Field(default=5.0, ge=0.5, le=60.0)
    probe_concurrency: int = Field(default=20, ge=1, le=500)
    probe_tls_ports: list[int] = Field(
        default_factory=lambda: [443, 8443, 9443, 4443, 10443, 6443]
    )
    probe_legacy_protocols: bool = True
    chain_trust: Literal["public_only", "always", "off"] = "public_only"
    ca_bundle: str | None = None


class OwnershipConfig(BaseModel):
    """Domain ownership via RDAP (org_profile M1, EPIC #182). Opt-in.

    One HTTPS GET per seed domain against the registry RDAP server named by the
    IANA bootstrap file, plus ``rdap.org`` as fallback. Passive and keyless --
    same risk class as ``discovery.asn``'s RIPEstat calls, and the same
    fail-soft posture.

    SAFETY: the next hop is chosen by a remote party (bootstrap entry, or a
    302 from rdap.org), so requests go through ``scanner/pipeline/safe_http.py``
    -- https only, address validated and pinned, redirects re-validated. None
    of that is configurable; there is no switch here to turn off verification
    or pinning.

    ``max_domains`` caps how many domains the stage will query. The default
    seed set is every base domain in scope, which on a large estate is
    unbounded; past the cap the remaining domains are skipped and the run is
    flagged ``truncated`` rather than quietly issuing thousands of registry
    queries. ``deadline_seconds`` is the same cap in the time dimension.

    PII: only org/registrar/abuse-email/dates/statuses/DNSSEC/NS are written;
    the raw RDAP contact block never reaches disk, and ``ownership.json`` is a
    restricted artifact (operator+) in the API.
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    max_domains: int = Field(default=50, ge=1, le=5_000)
    timeout_seconds: int = Field(default=15, ge=5, le=120)
    deadline_seconds: int = Field(default=300, ge=10, le=3_600)


class DnsHygieneConfig(BaseModel):
    """Zone hygiene for the org's own domains (org_profile M2, EPIC #182). Opt-in.

    NS/SOA/CAA/DNSSEC/wildcard are ordinary DNS queries through dnsx -- the
    same risk class as ``discovery.domain_monitor``.

    ``axfr_probe`` is the one active check in the whole module and is off by
    default: a zone transfer attempt is a request the target's nameserver logs
    as such. It is deliberately reachable **only** from the config file. It is
    not in ``EDITABLE_PATHS`` (``api/services/config_override.py``) because
    those overrides are installation-wide rather than per-tenant, so a platform
    admin would enable AXFR for every tenant's scans at once; and it is not a
    field of ``StartScanRequest`` because that would move the decision onto the
    ``operator`` who starts a scan rather than the party that authorizes the
    target. Two further gates live in the stage: only this run's own seed
    domains are probed, and every nameserver address must pass
    ``safe_http.is_public_address``.

    ``max_domains``/``deadline_seconds`` bound the stage the same way they
    bound ``ownership``; past either the run is flagged ``truncated``.
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    max_domains: int = Field(default=50, ge=1, le=5_000)
    timeout_seconds: int = Field(default=15, ge=5, le=120)
    retries: int = Field(default=1, ge=0, le=5)
    deadline_seconds: int = Field(default=300, ge=10, le=3_600)
    # The only active check in org_profile. See the class docstring before
    # moving this anywhere an API caller can reach.
    axfr_probe: bool = False
    axfr_timeout_seconds: int = Field(default=10, ge=1, le=60)


class MailPostureConfig(BaseModel):
    """Mail authentication posture (org_profile M2, EPIC #182). Opt-in.

    MX/SPF/DMARC/DKIM/TLS-RPT are DNS-only. ``mta_sts_http`` adds the single
    HTTP request in the module -- the MTA-STS policy document -- which goes
    through ``scanner/pipeline/safe_http.py`` with zero redirects (RFC 8461
    section 3.3) and a 64 KiB body cap, because ``mta-sts.<domain>`` is an A
    record the scanned party controls.

    ``dkim_selectors`` is capped at 20 entries and each one must be a DNS label
    (``[a-z0-9-]{1,63}``): it is interpolated into ``{selector}._domainkey.
    {domain}`` and passed to dnsx. The stage additionally enforces an absolute
    ceiling of ``mail_posture.MAX_DKIM_QUERIES`` lookups regardless of how many
    domains and selectors are configured.
    """

    enabled: bool = False
    # Empty domains = use validated FQDN inputs (base domains / registered names).
    domains: list[str] = Field(default_factory=list)
    max_domains: int = Field(default=50, ge=1, le=5_000)
    timeout_seconds: int = Field(default=15, ge=5, le=120)
    retries: int = Field(default=1, ge=0, le=5)
    deadline_seconds: int = Field(default=300, ge=10, le=3_600)
    dkim_selectors: list[str] = Field(
        default_factory=lambda: ["default", "google", "selector1", "selector2", "k1", "mail"],
        max_length=20,
    )
    mta_sts_http: bool = True
    mta_sts_timeout_seconds: int = Field(default=10, ge=1, le=60)

    @field_validator("dkim_selectors")
    @classmethod
    def validate_dkim_selectors(cls, selectors: list[str]) -> list[str]:
        for selector in selectors:
            if not _DNS_LABEL_RE.match(selector):
                raise ValueError(
                    f"mail_posture.dkim_selectors entry {selector!r} is not a DNS label "
                    "([a-z0-9-], 1-63 characters)"
                )
        return selectors


class ControlsConfig(BaseModel):
    enabled: bool = True


class RelatedDomainsConfig(BaseModel):
    enabled: bool = False
    # Which domains count as *verified ours*. Everything the sources turn up
    # outside this set becomes a candidate, so it is the stage's trust anchor
    # and belongs here rather than being borrowed from the ownership stage,
    # whose own list is sized by an RDAP call budget (max_domains).
    domains: list[str] = Field(default_factory=list)
    sources: list[str] = Field(
        default_factory=lambda: ["cert_san", "ct_org", "reverse_ns", "reverse_mx"]
    )
    excluded_ns_providers: list[str] = Field(
        default_factory=lambda: [
            "cloudflare.com", "awsdns", "googledomains", "azure-dns",
            "dnsmadeeasy", "dnssimple", "nsone", "akamaitech", "digitalocean",
            "he.net", "dynect", "ovh.net", "nic.ru", "reg.ru", "selectel.ru",
            "yandex.net", "yandex.ru", "ns1.com", "ns2.com", "ultradns",
        ]
    )
    excluded_mx_providers: list[str] = Field(
        default_factory=lambda: [
            "google.com", "googlemail.com", "outlook.com", "protection.outlook.com",
            "pphosted.com", "mimecast.com", "yandex.ru", "yandex.net", "mail.ru",
            "zoho.com", "protonmail.ch", "mxroute.com",
        ]
    )
    max_candidates: int = Field(default=500, ge=1, le=5000)
    min_confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    merge_into_scope: bool = False
    auto_merge: bool = False
    max_merged_domains: int = Field(default=25, ge=1, le=500)
    timeout_seconds: int = Field(default=15, ge=1, le=120)


class CredentialLeaksConfig(BaseModel):
    enabled: bool = False
    provider: str = "hibp"
    # Prefer env OCTO_HIBP_API_KEY / HIBP_API_KEY over committing secrets to YAML
    api_key: str = ""
    domains: list[str] = Field(default_factory=list)
    max_domains: int = Field(default=50, ge=1, le=500)
    timeout_seconds: int = Field(default=15, ge=1, le=120)
    deadline_seconds: int = Field(default=300, ge=5, le=3600)
    reveal_identifiers: bool = False


class OrgProfileConfig(BaseModel):
    """Organization profile module (EPIC #182). M1 ships ``ownership``, M2 adds
    ``dns_hygiene`` and ``mail_posture``; M3 adds ``controls``; M4 adds ``related_domains``;
    M5 adds ``credential_leaks``."""

    ownership: OwnershipConfig = Field(default_factory=OwnershipConfig)
    related_domains: RelatedDomainsConfig = Field(default_factory=RelatedDomainsConfig)
    dns_hygiene: DnsHygieneConfig = Field(default_factory=DnsHygieneConfig)
    mail_posture: MailPostureConfig = Field(default_factory=MailPostureConfig)
    credential_leaks: CredentialLeaksConfig = Field(default_factory=CredentialLeaksConfig)
    controls: ControlsConfig = Field(default_factory=ControlsConfig)


class SlackAlertConfig(BaseModel):
    enabled: bool = False
    # Prefer env OCTO_SLACK_WEBHOOK over committing secrets to YAML.
    webhook_url: str = ""


class TelegramAlertConfig(BaseModel):
    enabled: bool = False
    # Prefer env OCTO_TELEGRAM_BOT_TOKEN / OCTO_TELEGRAM_CHAT_ID.
    bot_token: str = ""
    chat_id: str = ""


class SmtpAlertConfig(BaseModel):
    """Outbound SMTP via local Maddy (or any relay). Phase 5.3."""

    enabled: bool = False
    # Prefer env OCTO_SMTP_HOST / OCTO_SMTP_PORT / OCTO_SMTP_FROM / OCTO_SMTP_TO.
    host: str = "127.0.0.1"
    port: int = Field(default=25, ge=1, le=65535)
    from_addr: str = ""
    # Comma-separated or list; env OCTO_SMTP_TO overrides as comma-separated.
    to_addrs: list[str] = Field(default_factory=list)
    username: str = ""
    password: str = ""
    use_starttls: bool = False
    timeout_seconds: int = Field(default=30, ge=5, le=300)
    # Deliverability hygiene before send (DKIM TXT + PTR).
    dkim_selector: str = ""
    require_dkim: bool = False
    require_ptr: bool = False
    # Host/IP whose PTR is checked; empty = SMTP host.
    ptr_hostname: str = ""


class AlertsConfig(BaseModel):
    enabled: bool = False
    min_severity: Literal["critical", "high", "medium", "low", "unknown"] = "high"
    # When true, skip notifications unless a report diff found changes.
    on_diff_only: bool = False
    slack: SlackAlertConfig = Field(default_factory=SlackAlertConfig)
    telegram: TelegramAlertConfig = Field(default_factory=TelegramAlertConfig)
    smtp: SmtpAlertConfig = Field(default_factory=SmtpAlertConfig)


class DefectDojoConfig(BaseModel):
    """Push Generic Findings Import JSON to DefectDojo API v2 (reimport-scan)."""

    enabled: bool = False
    # Prefer env OCTO_DEFECTDOJO_URL / OCTO_DEFECTDOJO_API_KEY over YAML secrets.
    url: str = ""
    api_key: str = ""
    product_name: str = "Shapoclyack"
    product_type_name: str = "Network"
    # Stable engagement name so reimport closes mitigated findings across runs.
    engagement_name: str = "Shapoclyack"
    test_title: str = "Shapoclyack NSE"
    min_severity: Literal["critical", "high", "medium", "low", "unknown"] = "high"
    include_without_cve: bool = True
    close_old_findings: bool = True
    active: bool = True
    verified: bool = False
    auto_create_context: bool = True
    verify_ssl: bool = True
    timeout_seconds: int = Field(default=60, ge=5, le=600)


class SchedulerConfig(BaseModel):
    # In-process / compose scheduler (python -m scanner.scheduler). Disabled by default.
    enabled: bool = False
    # 5-field cron (UTC): minute hour day-of-month month day-of-week (0=Sunday).
    cron: str = "0 2 * * *"
    # If > 0, use a fixed interval instead of cron.
    interval_seconds: int = Field(default=0, ge=0, le=31_536_000)
    mode: Literal["safe", "balanced", "fast"] | None = None
    delta: bool = False
    skip_nse: bool = False
    notify: bool = False
    export_defectdojo: bool = False
    # 0 = run forever; >0 stops after N successful schedule ticks (useful for tests).
    max_runs: int = Field(default=0, ge=0, le=1_000_000)

    @field_validator("cron")
    @classmethod
    def validate_cron(cls, expr: str) -> str:
        parts = expr.split()
        if len(parts) != 5:
            raise ValueError("cron must have 5 fields: minute hour dom month dow")
        return expr


class AppConfig(BaseModel):
    _reject_removed = model_validator(mode="before")(_reject_removed_top_level_keys)

    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    profiles: dict[str, ProfileConfig]
    batching: BatchingConfig = Field(default_factory=BatchingConfig)
    dns: DnsConfig = Field(default_factory=DnsConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    ports: PortsConfig = Field(default_factory=PortsConfig)
    # Optional; defaults to ServiceProbeConfig.backend ("pulse") when key omitted.
    service_probe: ServiceProbeConfig = Field(default_factory=ServiceProbeConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    enrichment: EnrichmentConfig = Field(default_factory=EnrichmentConfig)
    fingerprint: FingerprintConfig = Field(default_factory=FingerprintConfig)
    screenshots: ScreenshotConfig = Field(default_factory=ScreenshotConfig)
    reachability: ReachabilityConfig = Field(default_factory=ReachabilityConfig)
    nuclei: NucleiConfig = Field(default_factory=NucleiConfig)
    tls_posture: TlsPostureConfig = Field(default_factory=TlsPostureConfig)
    org_profile: OrgProfileConfig = Field(default_factory=OrgProfileConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    defectdojo: DefectDojoConfig = Field(default_factory=DefectDojoConfig)
    scheduler: SchedulerConfig = Field(default_factory=SchedulerConfig)

    @field_validator("profiles")
    @classmethod
    def require_standard_profiles(cls, profiles: dict[str, ProfileConfig]) -> dict[str, ProfileConfig]:
        for name in ("safe", "balanced", "fast"):
            if name not in profiles:
                raise ValueError(f"missing required profile '{name}'")
        return profiles

    @model_validator(mode="after")
    def runtime_mode_defined(self) -> AppConfig:
        if self.runtime.mode not in self.profiles:
            raise ValueError(f"runtime.mode '{self.runtime.mode}' is not defined in profiles")
        return self


def load_config(raw: dict[str, Any]) -> AppConfig:
    """Parse and validate a raw YAML dict. Raises pydantic.ValidationError on failure."""
    return AppConfig.model_validate(raw)


def format_validation_error(exc: ValidationError) -> str:
    lines = ["configuration validation failed:"]
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"])
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)
