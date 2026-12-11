# Configuration

Scanner configuration is YAML-based. The default file is
`scanner/config/default.yaml`; deployments can provide another file through
`OCTO_CONFIG`.

## Configuration order

Effective scanner settings are built from:

1. the selected YAML file;
2. deployment environment variables;
3. installation-wide API overrides for whitelisted editable paths;
4. job-specific options.

API overrides are validated against the full scanner schema before persistence.
Secrets are not exposed or editable from the Web UI.

The System page edits `service_probe.pulse.plugins_dir` and
`service_probe.pulse.plugin_sources`
([console](ui.md#pulse-plugin-repositories)). An empty directory keeps the
usual resolution order. An empty source list does not require a fetch
receipt. Neither value is sent to a sensor: the directory is a path on the
API host, and the list is the receipt that host's fetch wrote.

Validate a file before using it — the parse runs the same schema the pipeline
does and starts no external tool:

```bash
python -m scanner.main --config scanner/config/default.yaml --validate-config
```

Exit code `0` means the file is accepted; `2` names the failing key.

## Configuration file sections

Every top-level key of the YAML, what it controls, and where it is described in
full. The schema itself is `scanner/pipeline/config_schema.py` (`AppConfig`) —
a wrongly typed or out-of-range value is refused at load, not at the stage that
would have used it. An **unrecognized** key is ignored rather than refused, so a
misspelled key silently keeps the default: validate, then check the effective
value on the System page rather than assuming the file was applied.

| Section | Controls | Detail |
|---|---|---|
| `runtime` | Speed profile, output/state/log directories, timeouts, retries, per-stage concurrency, `skip_nse` | [Profiles](#profiles), [Operations](operations.md) |
| `profiles` | The named speed profiles `runtime.mode` selects | [Profiles](#profiles) |
| `batching` | Bounded IPv4/IPv6 subnet batching | [Scan performance](scan-performance.md), [Architecture](architecture.md) |
| `discovery` | Alive-host discovery: source, discovery profile, CT logs, brute force, Cloudflare, ASN, cloud resources, domain monitoring, delta | [Discovery modules](#discovery-modules), [Scan performance](scan-performance.md) |
| `ports` | Port stage: protocol, port lists, UDP top-N, naabu scan type | [Protocol selection](#protocol-selection) |
| `service_probe` | Service/version detection: `backend` is `pulse` and nothing else (`nmap`, `hybrid` and `shadow` are refused, [Migrating off Nmap](nmap-migration.md)); `pulse.plugins` (default `true`) switches the Rhai plugins on or off. `pulse.plugins_dir` and `pulse.plugin_sources` name the git content directory and extra plugin repositories (a branch or tag needs a full 40-character commit); a speed profile cannot override them. The System page edits both, and a sensor job does not receive them | [Pulse backend](pulse-backend.md), [Pulse plugins](pulse-plugins.md), [console](ui.md#pulse-plugin-repositories) |
| `reporting` | Which report formats a run writes (Markdown, HTML, CSV, JSON, PDF) and the PDF's title/org | [Operations](operations.md), [Reports and compliance](reports-and-compliance.md) |
| `enrichment` | CVSS v4, GeoIP and ASN datasets | [Enrichment sources](#enrichment-sources) |
| `fingerprint` | HTTP fingerprinting of already-open web ports: technology catalogue, versions, CPE, exposed consoles and gateways | [Web fingerprinting](web-fingerprinting.md), [Scan performance](scan-performance.md) |
| `dns` | Resolvers passed to nuclei (`-resolvers`) and dnsx (`-r`); empty = the host's `/etc/resolv.conf` | [Network requirements](network-requirements.md#dns-resolvers) |
| `nuclei` | Nuclei stage: template directory, severities, caps, rate limit, OAST server | [NSE and vulnerability checks](#nse-and-vulnerability-checks) |
| `tls_posture` | Certificate and chain validity, chain trust (`chain_trust`, `ca_bundle`; sensor config only), key and signature strength, hostname mismatch, legacy protocols (`probe_legacy_protocols`) and cipher findings | [Pulse backend](pulse-backend.md#what-the-probe-checks-and-what-it-can-establish) |
| `org_profile` | Organization profile: ownership, related domains, DNS hygiene, mail posture, credential leaks, controls | [Модуль «Профиль организации»](org-profile-module.ru.md) (RU) |
| `alerts` | Slack, Telegram and SMTP run summaries (`--notify`) | [Operations](operations.md) |
| `defectdojo` | Export of findings to DefectDojo (`--export-defectdojo`) | [Operations](operations.md) |
| `scheduler` | The scanner container's own cron loop, for single-tenant deployments | [Operations](operations.md) |

Tenant-scoped scheduling in the API (`/api/schedules`) is a different mechanism
from `scheduler:` and is the one to use in a multi-tenant install.

## Profiles

There are **two** profile settings, and they are not the same list. Mixing them
up is the usual reason a run behaves unlike the one that was intended.

### Speed profile (`runtime.mode`, `--mode`)

Picks one entry of the YAML's `profiles:` map: probe rates, top-ports count and
the Pulse pace (`pulse.rate`, `pulse.concurrency`, `pulse.host_parallel`). Accepted values are `safe`, `balanced`
(default) and `fast`; the shipped `default.yaml` also defines a `test` profile
for the test suite, which `runtime.mode` does not accept.

| `runtime.mode` | Behavior | Recommended use |
|---|---|---|
| `safe` | Lower rates, conservative external-tool settings, gentle Pulse pace | First scan, fragile or remote links |
| `balanced` | Normal rates and staged gap handling | Routine authorized scanning |
| `fast` | Higher rates and reduced secondary work | Controlled, high-capacity environments |

### Discovery profile (`discovery.profile`)

Picks how hard the discovery stage works within the chosen speed profile:
a rate multiplier over it, plus verification, ICMP and reverse-hostname work.
Accepted values are `auto` (default), `fast`, `balanced`, `thorough` and
`custom`.

| `discovery.profile` | Rate vs. speed profile | Verify | ICMP | Reverse DNS |
|---|---|---|---|---|
| `fast` | ×1.5 | no | no | no |
| `balanced` | ×1.0 | no | no | no |
| `thorough` | ×0.75 | yes | yes | yes |
| `custom` | preset not applied — the `discovery.*` keys are used as written | — | — | — |

`auto` derives the preset from `runtime.mode`: `fast` → `fast`,
`balanced` → `balanced`, `safe` → `thorough`. So `safe` is the slower *and*
the more exhaustive setting, which is why it is the right first run.

Exact values are defined in the active YAML
(`scanner/config/default.yaml`) and in `scanner/pipeline/discovery_profiles.py`.
Do not treat the tables as a fixed performance guarantee.

### IPv6 batching and directly attached discovery

`batching.ipv6_prefix` defaults to `/120`. A wider IPv6 network is split into
that prefix before discovery and port scanning, but only while the result stays
under `batching.max_ipv6_batches` (4096 by default). A target such as `/64`
therefore fails configuration at run time with the calculated batch count
instead of expanding an effectively unbounded address space or silently
scanning only its first 65,536 addresses. Narrow IPv6 scope to known subnets or
addresses; raising the cap is an explicit capacity decision.

`discovery.icmp` invokes fping once per address family. IPv4 uses `-4`, IPv6
uses `-6`, so a mixed batch does not let the binary's default family silently
skip half the targets.

For a sensor attached to an internal Ethernet segment, `discovery.l2.enabled`
adds an opt-in ARP sweep through Pulse ([L2 discovery](pulse-backend.md#l2-discovery); no Nmap needed). It never widens scan scope: configured
`discovery.l2.networks` must be contained in the run targets, and an empty list
derives only in-scope private/link-local IPv4 networks. `max_hosts` bounds work
before a packet is sent and `max_rate` is the target packet rate, lowered by the tenant scan policy; Pulse is given `max_rate` divided by `mcast_solicit + 2` (the trigger datagram, the kernel's ARP retries and one more for what was measured on top), an estimate from runs on 4 and 55 live hosts of 253, not a guarantee ([L2 discovery](pulse-backend.md#l2-discovery)). Pulse cannot pin an interface, so `interface` restricts the networks to those the kernel routes on-link through it.
After ARP, optional UDP/137 NetBIOS and UDP/5353 mDNS probes record names in
`l2_discovery.json` and merge them into `hostnames.json` under the separate
`l2` field. A fragile/`skip_service_probe` policy leaves ARP discovery on but
disables those protocol-specific name probes. A missing Pulse binary or a failed
run is recorded in the artifact rather than disguised as an empty network.

## Input contract

| File | Values | Notes |
|---|---|---|
| `scanner/inputs/ranges.txt` | IPv4/IPv6 address or CIDR | One entry per line |
| `scanner/inputs/domains.txt` | FQDN | Normalized and resolved |
| `scanner/inputs/ports.txt` | TCP port or supported range | Optional override |
| `scanner/inputs/ports_udp.txt` | UDP port or supported range | Optional override |

Invalid lines are reported. A run with no valid targets exits with code `3`.

## Protocol selection

TCP is the default. UDP adds materially more time and uncertainty; keep its port
list focused. Combined scans preserve protocol in intermediate and aggregate
results.

```yaml
ports:
  protocol: tcp        # tcp | udp | tcp_udp
  top_udp_ports: 100
```

`tcp_udp` runs both and keeps the protocol on every port record, in the
intermediate artifacts and in the aggregate.

## NSE and vulnerability checks

There are no NSE profiles any more: the Nmap stage was removed (#548), and
`nse_profiles`, `profiles.<mode>.nmap_timing` / `nse_profile` / `nse_concurrency` /
`nse_max_rate`, `runtime.nse_concurrency` / `nse_max_rate` / `nse_hosts_per_scan`,
`service_probe.shadow` and `service_probe.backend: nmap|hybrid` stop the scanner
at load time ([Migrating off Nmap](nmap-migration.md) has the replacement for
each). What is checked after port discovery is Pulse's probes and Rhai plugins,
Nuclei, and the TLS stage; enable the broader Nuclei severities for authorized
targets and a suitable maintenance window.

`runtime.nse_timeout_seconds` is kept: it caps one Pulse invocation. The
environment variables `OCTO_SERVICE_BACKEND` (only `pulse` is accepted) and
`OCTO_PULSE_SHADOW` (refused when truthy) are the other two places the old
choice could be made.

Nuclei is an optional stage. Template version, severity filters, concurrency,
and rate limits should be pinned in production.

`nuclei.network_templates` (default `true`) adds a second pass for services that are
not web: a short table of templates that stand in for the removed Nmap SMB checks (today
`smb-signing-not-required`, for `smb2-security-mode`), run against `host:port` of the
endpoints Pulse named as that service, on whatever port. It follows `nuclei.severities`
and `nuclei.exclude_tags`, is skipped in a pinned (`template_ids`) verification run, never
uses OAST, and records what it did under `coverage.network` in `nuclei.json`. `false`
turns it off. The table, the live checks and the limits:
[NSE vuln coverage](nse-vuln-coverage.md).

Out-of-band (OAST) templates are off by default: nuclei runs with
`-no-interactsh` and skips every template that needs an interactsh callback
URL. `nuclei.interactsh_server` turns them on against an interactsh server you
run, with its token in `OCTO_INTERACTSH_TOKEN`. What that server and the
scanned hosts then need to reach is in
[network requirements](network-requirements.md#out-of-band-testing-interactsh).

## Screenshots

Web screenshot capture is opt-in and delegated to an isolated browser worker.
Published scanner, API, and all-in-one images do not contain Playwright or
Chromium. Installing a browser inside the scanner pod is not a supported
deployment; the stage skips with `worker.unavailable` when
`SCREENSHOT_WORKER_URL` is unset or the worker does not answer.

`screenshots.enabled` defaults to false. The console setting is a bool. A
sensor overlay cannot enable the stage on a host whose own file has it off.
The stage reuses already-open web ports (the same candidate set as
fingerprint). It does not scan new ports. Redaction paints a black overlay on
obvious credential and payment form fields before the PNG is returned; a name
in a heading is not redacted. That is why PNG download stays operator-only
and retention still deletes pixels. `screenshots.json` is a text artifact and
is kept.

See [operations.md](operations.md#screenshot-retention) for artifact retention
and [k8s-hardening.md](k8s-hardening.md) for the worker Deployment.

## Discovery modules

Optional modules include:

- CT-log subdomain collection;
- wordlist-based subdomain discovery (built-in list, an operator-set
  `ct.brute_force.wordlist_file` path, or a tenant-uploaded wordlist selected
  per scan — see below);
- Cloudflare zone import;
- ASN/prefix discovery via RIPEstat;
- public cloud-resource candidate checks;
- typosquat and dangling-CNAME monitoring;
- offline ASN and GeoIP enrichment.

Several modules query third-party infrastructure. Enable them deliberately,
keep candidate/concurrency caps, and review their data-handling policies.

### Subdomain takeover detection

`discovery.domain_monitor` (off by default) resolves every in-scope FQDN with
its CNAME chain and addresses, and judges the chain against the takeover
catalogue in `scanner/pipeline/takeover_fingerprints.json`. Each of its entries
names a service, the CNAME targets it hands out, how an unclaimed resource
shows (NXDOMAIN of the target, or a page the provider serves), and a status:
`vulnerable`, `edge_case` (claimable only under the condition its note names;
the note is quoted in the finding) or `not_vulnerable`. Findings land in
`domain_monitor.json` under the `dangling_cname` section, each with an
`evidence` block (chain, DNS status per record type, service and its status,
which check ran, fingerprint id, HTTP status, the names that returned NXDOMAIN
and what the repeat query said):

| `kind` / `confidence` | Severity | When |
|---|---|---|
| `subdomain_takeover` / `confirmed` | high (`vulnerable`), medium (`edge_case`) | NXDOMAIN of a claimable resource name (Azure, Elastic Beanstalk, …) on both A and AAAA and again on a repeat query — for App Service, also no `asuid.<name>` TXT verification record — or the provider's unclaimed-resource page for the org's name |
| `subdomain_takeover` / `heuristic` | medium (`vulnerable`), low (`edge_case`) | The chain points at a claimable service and the name has no address, so nothing could be checked |
| `dangling_cname_nxdomain` / `confirmed` | high | The chain ends at an uncatalogued name that does not exist, and its registrable domain does not exist either, asked twice. Only for a domain a registry sells: under a suffix from the ICANN section of the Public Suffix List or from a public registry's private-section block (`com.ru`, `org.ru`, `net.ru`, `uk.com`, `br.com`, `co.cz`, `eu.org`, `pp.ua`, `krakow.pl`, …; the list is `PUBLIC_REGISTRY_OPERATORS` in `scanner/pipeline/public_suffix.py`), under a TLD on the list and not special-use (`.local`, `.internal`, `.test`, `home.arpa`, …). A domain on registry hold also answers NXDOMAIN: check RDAP before acting |
| `dangling_cname` / `heuristic` | low | The chain ends at a non-existent name under a hosting platform's suffix (the list's private section, registries aside) that the catalogue does not know. Whether the platform lets a stranger re-create that name is unknown — check it |

What matched but is not a finding is listed under `not_reported` with the
reason, so a reviewer can see what was looked at: `service_not_vulnerable`,
`target_exists`, `fingerprint_not_matched`, `http_inconclusive`,
`http_confirm_disabled`, `http_target_cap`, `sinkholed` (the address was
0.0.0.0/8, 127.0.0.0/8, `::` or `::1`, which is what a filtering resolver
answers; the request is never sent), `private_address` (any other non-public
answer -- an RPZ walled garden, a fake-IP range, a split-horizon view, also
the deprecated `fec0::/10` site-local space; the request would not reach the
provider, so it is not sent either), `address_refused_by_scope`
(also written, once, to the run's scope-denials artifact), `domain_verified`,
`registrable_domain_exists`, `target_not_registrable`,
`nxdomain_not_repeated`, `dns_inconclusive` and `dns_no_answer`.

The DNS side is strict on purpose. A and AAAA are asked in separate dnsx runs:
with both in one run dnsx 1.2.3 reports the rcode of the last query only, which
turned a name with an A record into NXDOMAIN. AAAA is asked only for the names
whose A answer carried no usable address -- a public IPv4 address already
settles the name, a fake-IP or walled-garden one does not. An address from
either query means the name resolves; NXDOMAIN needs both. SERVFAIL, REFUSED,
a timeout (dnsx then writes no row at all) or the two queries disagreeing
decide nothing: the name is `dns_inconclusive` or `dns_no_answer` whatever
service it points at, and it is listed under `dns_unanswered`; if its chain had
already reached a claimable service, it is also an undecided takeover candidate
(`candidates_unanswered`). The same holds for the follow-up lookups -- the
registrable domain, the `asuid` record, the repeat query -- and an NXDOMAIN
that arrives with an address counts as unanswered too. A resolving candidate
the HTTP check could not decide (no answer, a sinkhole or private address, a
scope refusal, the cap, the check switched off) is listed in
`candidates_unconfirmed`. The DNS structure control stays rated by its
findings; its coverage counts only the answered names, and its explanation
gives each of the three lists with its count, the first ten names and
"+N more" -- never "all passed" while any of them is non-empty. It is
`not_checked` only when nothing was answered at all.

| Key | Default | Meaning |
|---|---|---|
| `takeover_http_confirm` | `true` | For a candidate that resolves: one GET per scheme (HTTPS, then HTTP) to the org's own name, pinned to the address just resolved, `Host` and TLS SNI set to that name. Only a public address is contacted, so the request lands on the provider's infrastructure, not the org's: a sinkhole or private answer is listed instead, and so is an address the approved scan scope denies. No redirect is followed, at most 64 KiB is read, the proxy environment is ignored, TLS is not verified. Off, such candidates are `not_reported` with `http_confirm_disabled` |
| `takeover_http_concurrency` | `5` | Requests in flight. Held to the tenant policy's `max_host_concurrency` |
| `takeover_http_timeout_seconds` | `10` | Hard deadline per attempt, whole exchange included |
| `takeover_http_max_targets` | `200` | Names probed per run; the rest are `not_reported` with `http_target_cap` and the section says `truncated` |

The tenant scan policy's `skip_service_probe` (the `fragile` profile) turns
`takeover_http_confirm` off and never back on; the DNS lookups stay.

**Resolvers.** The verdicts are only as good as `dns.resolvers`. A filtering
resolver (RPZ, a blocking public resolver) that answers NXDOMAIN for names it
blocks makes a CNAME into a blocked provider look unclaimed. The repeat query
catches a flapping answer, not a consistent policy, so point `dns.resolvers` at
a plain recursive resolver when this check is on.

**The catalogue.** It is loaded and validated before the stage's first lookup;
a malformed file raises, and like any stage error that fails the whole run
(`STAGE_FAILURE`) rather than reporting nothing. Statuses come from public
research — mainly [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz),
the comments in its issue threads, and the nuclei-templates takeover set — and
each entry records its sources and the date they were read; `checked` is that
date, not a live re-test of the provider. An entry whose sources leave the
takeover in doubt is `edge_case`, and the schema refuses an `edge_case` without
a note. To refresh an entry, re-read its sources, update
`status`/`fingerprints`/`note`/`checked`, and run
`tests/test_takeover_catalogue.py`. Providers change their error pages without
notice; until the entry is updated, what would have been a confirmation shows
up as `fingerprint_not_matched`.

### Tenant-uploaded wordlists

Operators can upload custom brute-force dictionaries through the API/UI
(`POST /api/wordlists`, or the **Wordlists** page) instead of baking a file
into the image or a mounted volume. A wordlist is stored per tenant, normalized
to the scanner's on-disk shape (lowercased, de-duplicated, blank/comment lines
dropped), and selected per scan via `StartScanRequest.wordlist_id`. Selecting a
`subdomain` list enables `ct.brute_force` for that scan with the uploaded list;
a `bucket` list enables cloud-storage discovery. This is **local-execution
only** — a sensor (the remote scanning node, API resource `agents` with
`agent_kind = scanner`) runs its own mounted config and never sees the uploaded
file, so a `wordlist_id` on a scan in `agent` execution mode (i.e. one handed
to a sensor) is rejected. Caps:
`OCTO_WORDLIST_MAX_WORDS` (default 50000) and `OCTO_WORDLIST_MAX_BODY_BYTES`
(default 8 MiB).

## Enrichment sources

| Source | Purpose | Typical update |
|---|---|---|
| GeoIP MMDB | Country, city, and coordinates | Provider release cadence |
| ASN MMDB | ASN and organization | Provider release cadence |
| EPSS | Exploit probability | Daily |
| CISA KEV | Known exploitation | Daily |
| БДУ ФСТЭК | CVE ↔ BDU identity/provenance for observed findings | Full dump, **opt-in** |
| CVSS v4 overlay | Score/vector enrichment | With source updates |
| Debian Security Tracker | Vendor advisories for software→CVE matching | Daily, **opt-in** |
| Ubuntu USN | Vendor advisories for software→CVE matching | Daily, **opt-in** |

The Kubernetes enrichment overlay provides a shared PVC and scheduled refresh.
Placeholder fixture data is suitable only for tests.

A **City**-edition GeoIP database also yields latitude/longitude, which is what
the [Geo Map](ui.md#geo-map) plots. A Country-edition database is read through
the Country lookup instead (the City query raises against it), so it still
resolves countries and hosts are placed at their country's centroid with the
page saying so; those
coordinates are the registered position of the *network*, never the machine.
The JSON overlay accepts `latitude`/`longitude` (or `lat`/`lon`) per entry for
labs and tests.

### CVSS v4 baseline and refresh

`scanner/data/cvss4/cvss4.json` is committed and baked into every image as the
baseline, then kept current in place — the daily refresh does not rebuild it:

```bash
# Baseline rebuild — pages the whole NVD corpus, run rarely and by hand.
# Set NVD_API_KEY first: it is ~10x faster (50 vs 5 req/30s).
python3 scripts/fetch-cvss4-db.py --full -o scanner/data/cvss4/cvss4.json

# Incremental — what scripts/fetch-enrichment.sh runs daily.
python3 scripts/fetch-cvss4-db.py --last-mod-days 8
```

Every mode merges into the existing file, so a CVE already scored is never
dropped by a later run, and a `--full` rebuild that returns nothing (or fails
mid-way) refuses to publish rather than replacing a good database with an empty
one. `--seed` unions the image's committed baseline into an existing database,
which is how a newer baseline reaches a volume that already has one — the seed
"floor" in `fetch-enrichment.sh` only fires when the file is absent, and an
incremental run only adds recently-modified CVEs.

### NVD key during image builds

Scanner and all-in-one builds accept an optional BuildKit secret named
`nvd_api_key` for their enrichment refresh. Set `NVD_API_KEY_FILE` to a protected
key file outside the checkout, then pass its path without printing its contents:

```sh
docker build --secret id=nvd_api_key,src="$NVD_API_KEY_FILE" -t shapoclyack-scanner .
docker build --secret id=nvd_api_key,src="$NVD_API_KEY_FILE" -f Dockerfile.allinone -t shapoclyack-aio .
```

The mounted file supplies `NVD_API_KEY` only during the enrichment `RUN`; it is
not copied into the image or saved as an image environment variable. Do not
pass the key through build arguments or enable shell tracing around it.
Without a nonempty secret, refresh uses NVD's anonymous rate limit.
GitHub Actions accepts the repository secret `NVD_API_KEY` for both image CI
and publication; an absent secret leaves the anonymous path available. Jenkins
looks for the key file in `NVD_API_KEY_FILE`, then `/run/secrets/nvd_api_key`,
then `$HOME/.nvd-api-key`. The file stays outside the repository.
Protect that file with mode `0600`; temporary provisioning must remove it after
the build. Runtime refresh jobs still need their own `NVD_API_KEY`.
BuildKit secret changes do not invalidate cached enrichment layers: use a fresh
build or invalidate that layer when verifying a newly supplied key.

### NVD API: known traps

Every one of these cost real debugging time. They are the reason the fetcher
looks more defensive than a paging loop ought to.

- **`cvssV4Severity` does not select v4-scored CVEs.** Querying it returns a
  handful of results against a corpus where roughly a third of recent CVEs carry
  `cvssMetricV40`. There is no server-side way to ask for "CVEs with a v4
  score", so `--full` pages the entire corpus and filters client-side.
- **Throttling arrives as a trickle, not a 429.** Under concurrency NVD stops
  sending body bytes without closing the connection or returning an error code.
  Sockets stay `ESTABLISHED` with frozen byte counters. A socket timeout cannot
  catch this — it is per-operation, and the occasional few bytes reset it
  forever — so `_read_bounded()` puts a wall-clock ceiling on the whole body.
  Eight concurrent pages reliably triggered this within about five minutes;
  four is the shipped default.
- **HTTP 503 is routine**, not an outage. It appears mid-run under load and
  clears on backoff, so it is retried like 429 rather than treated as fatal.
- **Large pages can exceed the body deadline.** The fetcher defaults to 500
  CVEs per page to reduce response size. `--page-size` accepts 1 through 2000
  for full and incremental harvests; page offsets always use the selected size.
  Request pacing, retry limits, and the 120-second body deadline still apply.
- **Most older CVEs have no v4 score at all.** `CVE-2014-0160`, `CVE-2021-44228`
  and friends carry only `cvssMetricV31`/`cvssMetricV2`. CVSS v3.x is
  deliberately never substituted, since these scores are consumed downstream as
  genuine v4 — so a fetch restricted to well-known old CVEs returns nothing.
  About 1,900 entries do come from CVEs published before 2024, added
  retroactively by CNAs, which is why `--full` does not skip the older corpus.

### БДУ ФСТЭК identity enrichment

The BDU feed enriches an already observed CVE with one or more `BDU:*`
identifiers and records the source dump SHA-256/date. It does **not** create
findings from BDU-only records because the dump's affected-version text is
not treated as a machine-safe package/CPE constraint.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_BDU_FSTEC_DATABASE` | `scanner/data/bdu/bdu-overlay.json` | Overlay read by the API; hot-reloaded by mtime/size (see below) |
| `OCTO_BDU_FSTEC_FETCH_ENABLED` | `false` | Enables the large full-dump refresh in `fetch-enrichment.sh` |
| `BDU_FSTEC_URL` | `https://bdu.fstec.ru/files/documents/vulxml.zip` | Mirror override for the official XML dump |

`bdu.fstec.ru` presents a certificate issued under the Russian national root
(Russian Trusted Root CA), which stock trust stores do not carry: the refresh
then fails TLS verification on every run and no overlay is written. Add that
root to the PEM file named by `OCTO_CA_BUNDLE`, or point `BDU_FSTEC_URL` at a
mirror your trust store already accepts. Verification is never switched off.
The API re-checks the overlay at most once per `OCTO_ENRICHMENT_RELOAD_SECONDS`.

Manual refresh:

```bash
OCTO_BDU_FSTEC_FETCH_ENABLED=true scripts/fetch-enrichment.sh
# or parse an already-downloaded official dump:
python3 scripts/fetch-bdu-fstec.py --source vulxml.zip
```

### NVD CPE ranges (retro CVE matching)

The dataset [retro CVE matching](retro-cve-matching.md) re-asks about stored
service fingerprints: NVD's per-CVE product/version windows, compacted, in the
same directory, envelope and manifest as the overlays above (manifest key
`nvd_cpe`, floor `5000` products, not required). The file in git is the
8-product seed, and unit tests load that seed. A real release runs
`scripts/stage-release-nvd-cpe.sh` before `docker build`, so the image copies
a full dataset that was already on disk. Image builds and tests do not call
NVD. After installation the client's own key refreshes the copy:

```bash
NVD_API_KEY=... OCTO_NVD_CPE_FETCH_ENABLED=true python3 scripts/fetch-nvd-cpe.py --full
```

The daily refresh stays incremental and opt-in.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_NVD_CPE_DATABASE` | `scanner/data/nvd-cpe/nvd-cpe-ranges.json` | Where the dataset is read from. Reloaded on mtime/size change, no restart |
| `OCTO_NVD_CPE_FETCH_ENABLED` | `false` | Gate on every NVD request for this dataset. Unset, `api/services/cpe_ranges_fetch.py` refuses, `scripts/fetch-nvd-cpe.py` exits `3` and `scripts/fetch-enrichment.sh` prints a skip rather than a failure |
| `NVD_API_KEY` | *(unset)* | Shared with the CVSS4 refresh. Raises NVD's limit from 5 to 50 requests per 30 s — the difference between hours and minutes for `--full` |

```bash
# Once, the whole corpus (replaces the file):
OCTO_NVD_CPE_FETCH_ENABLED=true python3 scripts/fetch-nvd-cpe.py --full
# Daily increment from where the file's coverage ends, merged (what
# fetch-enrichment.sh runs with the flag set). More than 120 days behind: --full.
OCTO_NVD_CPE_FETCH_ENABLED=true python3 scripts/fetch-nvd-cpe.py
```

In Kubernetes: `kubectl apply -k k8s/shapoclyack/overlays/enrichment-nvd-cpe`
(ConfigMap `shapoclyack-enrichment-nvd-cpe` + the CronJob at `2Gi`; composes
with `base/enrichment-advisories`). The first `--full` harvest is not part of
the CronJob — see [retro-cve-matching.md](retro-cve-matching.md#the-dataset--apiservicescpe_rangespy).

### Vendor advisory datasets

The two advisory feeds behind [software→CVE matching](software-cve-matching.md)
sit in the same directory, the same envelope and the same manifest as the
overlays above, and differ in exactly one way: nothing fetches them unless the
installation says so.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_ADVISORY_FETCH_ENABLED` | `false` | Gate on every outbound request for advisory data. With it unset, `api/services/advisories/fetch.py` refuses and `scripts/fetch-enrichment.sh` prints a skip rather than a failure |
| `OCTO_DEBIAN_ADVISORY_DATABASE` | `scanner/data/advisories/debian-advisories.json` | Where the Debian dataset is read from |
| `OCTO_UBUNTU_ADVISORY_DATABASE` | `scanner/data/advisories/ubuntu-advisories.json` | Where the Ubuntu dataset is read from |

```bash
# One dataset, by hand. Exits 3 if the flag is unset — distinct from a failure.
OCTO_ADVISORY_FETCH_ENABLED=true python3 scripts/fetch-advisories.py debian

# Both, as part of the usual refresh (this is what the CronJob runs).
OCTO_ADVISORY_FETCH_ENABLED=true ./scripts/fetch-enrichment.sh
```

In Kubernetes the opt-in is one overlay:

```bash
kubectl apply -k k8s/shapoclyack/overlays/enrichment-advisories
```

That is `overlays/enrichment` plus the `base/enrichment-advisories` component,
which carries two things that belong together: the ConfigMap the CronJob reads
the flag from (through an `optional: true` `configMapKeyRef`, so not applying it
is the default) and the `2Gi` memory limit the Debian tracker parse needs. The
base CronJob stays at `1Gi`, which is what GeoIP/CVSS4/EPSS/KEV need — a cluster
that never took the opt-in must not have its pod rejected by a namespace
`LimitRange` for a dataset it does not fetch.

The API pod's enrichment initContainer deliberately does **not** get the flag.
It would turn a daily download into one per pod start, per replica, per rollout,
and the datasets are on the shared volume the CronJob already refreshes.

The Debian tracker document is around 50 MB, which is why this is a decision
rather than a default: an installation with no egress to
`security-tracker.debian.org` is a supported configuration, and the matcher
answers `unknown` instead of guessing.

The image ships a small committed **seed** of real advisories at both paths.
It is a seed, not a feed: it proves the path works and covers a handful of
packages. The manifest floors (`100000` Debian, `10000` Ubuntu) are sized for
the real feeds, so a build carrying only the seed is recorded `usable: false`
— reported, never fatal, because these datasets are not required.

Those same floors are what `scripts/fetch-advisories.py` refuses to publish
below. A feed answering `200` with a truncated document normalizes to a dozen
statements, and a floor of one would let that replace a corpus; refusing at the
number the manifest already keeps means the fetch and the report use one number.
A refresh that succeeds and still lands under the floor is not silent either —
`origin: fetch` with `usable: false` exits `1` (degraded).

### Provenance: what the image actually shipped

Every refresh writes `enrichment-manifest.json` next to the data, recording per
dataset where the bytes came from (`source`), the date the feed itself stamped
on them (`updated`), how many entries they hold, whether that count clears the
dataset's floor (`usable`), and — the field that matters — `origin`:

| `origin` | Meaning |
|---|---|
| `fetch` | This run pulled the dataset from its source |
| `seed` | The committed baseline, never replaced by a fetch |
| `stale` | A fetch was attempted and failed; the previous data is still in place |
| `missing` | No data at this path at all |
| `bundle` | Installed from an offline bundle ([air-gap.md](air-gap.md)); `GET /api/system`'s `enrichment_bundle` says which and when, and `source_origin` what the connected side called the dataset (`stale` there is degraded here too) |

A run that did not *attempt* a dataset — the advisory opt-in being off, or
`OCTO_ENRICHMENT_OFFLINE=true` on an air-gapped installation, which skips every
fetch — is a further case, and it writes none of these: it keeps
whatever the previous run recorded. That matters because the API pod's
enrichment initContainer runs the same script without the opt-in, so every API
rollout re-inspects datasets the nightly CronJob filled. Rewriting them to
`seed` would make `GET /api/system` report `origin: seed` over four hundred
thousand fetched entries and send an operator to a build log with nothing in it.

`GET /api/system` reports these alongside `age_days` on every enrichment entry
(`null` for an image built before the manifest existed, or a volume without
one). Set `OCTO_ENRICHMENT_MANIFEST` when the enrichment volume is mounted
somewhere other than `scanner/data/`.

`usable` answers the question `entries` leaves open. A dataset that ships with
a seed is present, has a build-time mtime and a non-zero entry count whether it
holds eight advisories or four hundred thousand; only the floor separates them,
and the build is the one that checked it. It reports `null`, not `false`, when
no manifest was found.

This exists because age alone cannot answer the question operators actually
have. A build whose EPSS fetch returned `403` ships the committed baseline and
is, from outside, identical to one that pulled a fresh corpus — the same file,
in the same place, with a build-time mtime
([#246](https://github.com/onixus/Shapoclyack/issues/246)).

`scripts/fetch-enrichment.sh` exits `0` when everything refreshed, `1` when a
source was unreachable but every required dataset still holds usable data, and
`2` when a required dataset (`cvss4`, `epss`, `kev`, `exploit`) is absent or is
a handful-of-CVEs stub. Only the last is fatal, and only for a release build —
see [operations](operations.md#enrichment-data-in-a-release-build).

## Startup safety: `OCTO_ENV`

The API runs as **`prod`** unless told otherwise, and a `prod` process **refuses
to start** while any of the following is still at its built-in default:

| Refusal | Why |
|---|---|
| `OCTO_JWT_SECRET` (or `API_SECRET_KEY`) unset, empty, or equal to the shipped default | The default is published in this repository, so anyone can mint a valid admin token |
| `OCTO_API_CORS` containing `*` (including when unset, which means `*`) | With credentials in play, any page a logged-in operator visits could call this API with their session. A `*` listed beside real origins is refused too — the wildcard matches everything regardless of what sits next to it |
| `OCTO_POSTGRES_URL` unset (it would fall back to a local SQLite file) or pointing at `sqlite://` | Postgres is a hard dependency, not an opt-in sidecar: tenants, users, assets, jobs, sensors and endpoint Agents (the `agents` table) and webhook deliveries live there. A per-replica file means a per-replica control plane, and the guarantees the durable control plane rests on — `SELECT … FOR UPDATE SKIP LOCKED` for job claims and leases, advisory locks for scheduler leader election — stop holding without saying so. The file also sits on the pod's ephemeral disk |
| **No console account exists** — the `users` table is empty and `OCTO_API_USERS` is unset (checked at startup, once the database is up) | The built-in demo accounts are not seeded in `prod`; their passwords are published in this repository. An install nobody can log into is a failure whether it is reported at startup or discovered at the login form |
| `OCTO_PUBLIC_BASE_URL` unset, or set to something without an `http(s)://` scheme | It is the URL the sensor install snippets tell a target host to fetch the installer from and report to, and it is written into the sensor's permanent `OCTO_API_URL`. With no configured value the API would fall back to the request's own `Host` header, letting the caller choose that URL ([#233](https://github.com/onixus/Shapoclyack/issues/233)) |
| `OCTO_POSTGRES_URL`, `OCTO_CLICKHOUSE_URL` or `OCTO_NATS_URL` still carrying a placeholder password from `k8s/shapoclyack/base/kustomization.yaml` | Those literals are as published as the JWT secret; they were unchecked only because they arrive inside a connection URL rather than as a variable of their own. All of them are checked by one rule, so a secret added to `base` later is covered without a new check ([#224](https://github.com/onixus/Shapoclyack/issues/224)) |
| `OCTO_JWT_SECRET_PREVIOUS` listing the shipped development secret, or repeating the current `OCTO_JWT_SECRET` | A rotation window that trusts a published key is not a rotation; a window that repeats the current key makes a half-finished rotation look finished ([#314](https://github.com/onixus/Shapoclyack/issues/314)) |
| `OCTO_JWT_ALGORITHM` set to anything but `HS256` | This installation holds one shared symmetric secret and no key material, so every other family is either unverifiable here or a token-forgery surface. Refused under `dev` too: an algorithm the build cannot honestly verify is never a local convenience ([#312](https://github.com/onixus/Shapoclyack/issues/312)) |
| `OCTO_AGENT_TOKEN` set on or after **2027-03-01** | The legacy shared agent token authenticates every sensor holding it as `tenant_id=default`. For an MSSP install that is the absence of the tenant isolation every other route enforces, so the deprecation has an end date rather than an open-ended warning ([#224](https://github.com/onixus/Shapoclyack/issues/224)) |
| **`OCTO_MASTER_KEY` unset while secrets are stored at rest** — any `webhook_subscriptions` row carries a secret or a configured header, or any account has enrolled a TOTP seed in `users.mfa_secret` ([#315](https://github.com/onixus/Shapoclyack/issues/315)); checked at startup, once the database is up | Those rows hold somebody else's Jira / ServiceNow / DefectDojo token. Without a key they are written to Postgres as typed, so a dump or a replica hands them over; rows already encrypted cannot be read back at all. An installation with no integrations starts with a warning instead — this refuses "forgot to configure", not "does not use this". That installation is checked again when it stops being one: in `prod`, creating or editing a subscription that carries a secret or a header **is refused** rather than writing the first one as typed — the request fails as a server misconfiguration and the same message goes to the API log ([#310](https://github.com/onixus/Shapoclyack/issues/310)) |

The point is that *"forgot to configure"* and *"configured"* must not look alike.
All problems are reported in one message, so fixing them does not take one
redeploy per variable, and the message names variables and never prints values —
it lands in logs and terminals.

```bash
OCTO_ENV=dev
```

`dev` allows every default above and is meant for a laptop, a kind cluster, or
the test suite. The `dev` overlay (`k8s/shapoclyack/overlays/dev`, inherited by
`kind-dev`) sets it; `base` and the `prod` overlay deliberately do not. Any other
value is rejected outright rather than guessed in either direction — a
misspelled `prodution` must not silently disable the checks.

Until **2027-03-01** a set `OCTO_AGENT_TOKEN` **warns** rather than refuses, and
the warning names that date. Breaking a working install needs notice, which is
what the date buys; what it does not buy is an indefinite warning nobody acts
on. Migrate before then: mint a per-tenant provisioning key
(`POST /api/tenants/{tenant_id}/provisioning-keys`), re-install the sensors with
it so they exchange it for a scoped agent JWT
(`POST /api/auth/agent/token`), then unset the variable.

### Transport encryption: what warns instead of refusing

A `prod` process also **warns** — it does not refuse — about two transports it
cannot verify ([#309](https://github.com/onixus/Shapoclyack/issues/309)):

| Warning | Fix |
|---|---|
| `OCTO_POSTGRES_URL` carries no `sslmode=` | libpq then negotiates TLS opportunistically and accepts whatever certificate it is handed, so credentials, tokens and scan results are readable by anything on the path. Append `?sslmode=verify-full&sslrootcert=/etc/ssl/postgres-ca/ca.crt` — see [operations](operations.md#transport-encryption) for mounting the CA |
| `OCTO_REPORT_SMTP_VERIFY_TLS=false` while a relay is configured | Report delivery then encrypts to the relay without verifying its certificate — protection against a passive listener and nobody else. Put the relay's CA in the image's trust store instead |

Both are warnings rather than refusals because, unlike a published default
password, neither value is distinguishable from a deliberate choice: a Postgres
reached over a Unix socket or an operator-owned encrypted link is a legitimate
install, and refusing would break every deployment that upgrades.
Whether `prod` should refuse instead was decided in #309: not yet, and why is
in [operations.md](operations.md#transport-encryption).

Everything except the console-account check is decided in `load_settings()`
from the environment alone. That one needs the database and therefore runs at
startup (`api/services/users.py:bootstrap`) — only the table can tell an
installation with a real admin from one with none.

The database refusal distinguishes an unset variable from one set to SQLite,
because those are different mistakes with the same consequence. Under
`OCTO_ENV=dev` the SQLite fallback stays exactly as it was: a laptop and the test
suite must not need a database to start.

## Environment variables


Validate the API settings in the current environment without starting
the service:

```bash
python -m api.settings --check
```

A successful check prints the effective configuration with credentials
and URL userinfo redacted. A setting counts as a credential when any word
of its name contains `secret`, `passw`, `passphrase` or `credential`, or
its last word is `key`/`token` (so `OCTO_ARTIFACT_S3_SECRET_ACCESS_KEY` is
hidden while `OCTO_SERVICE_TOKEN_MAX_TTL_DAYS` is shown);
`OCTO_ARTIFACT_S3_ACCESS_KEY_ID` is hidden as well. URL userinfo is cut at
the last `@`, because SQLAlchemy accepts `/`, `:`, `#` and `?` unencoded in
a password. A failed check names the variable that did not parse, such as
`ValueError in OCTO_DB_POOL_SIZE: invalid literal for int() with base 10:
<redacted>`, and never prints the rejected value itself. Use
`--no-effective-config` when only the exit status is needed. The command runs the same fail-closed production
validation as API startup; it does not connect to Postgres, NATS or
ClickHouse.

<details>
<summary>Machine-readable variables owned by <code>api/settings.py</code></summary>

This index is checked against the loader and against the human-facing
documentation below. It is not a second source of defaults.

<!-- BEGIN API SETTINGS ENV INDEX -->
```text
OCTO_ACCESS_TOKEN_EXPIRE_MINUTES
OCTO_AGENT_BUNDLE_DIR
OCTO_AGENT_DEPLOY_ENFORCE_SCAN_SCOPE
OCTO_AGENT_DEPLOY_SSH_PORTS
OCTO_AGENT_JWT_EXPIRE_MINUTES
OCTO_AGENT_JWT_SECRET
OCTO_AGENT_JWT_SECRET_PREVIOUS
OCTO_AGENT_MIN_VERSION
OCTO_AGENT_MTLS_CERT_DAYS
OCTO_AGENT_MTLS_CLIENT_CA
OCTO_AGENT_MTLS_EXPIRY_WARN_DAYS
OCTO_AGENT_MTLS_ISSUER_CERT
OCTO_AGENT_MTLS_ISSUER_KEY
OCTO_AGENT_MTLS_MODE
OCTO_AGENT_MTLS_TRUSTED_PROXIES
OCTO_AGENT_MTLS_TRUST_DOMAIN
OCTO_AGENT_RESULTS_INGEST_MAX_WAITING
OCTO_AGENT_RESULTS_INGEST_WAIT_SECONDS
OCTO_AGENT_RESULTS_MAX_BODY_BYTES
OCTO_AGENT_RESULTS_MAX_CONCURRENT_INGESTS
OCTO_AGENT_STALE_SECONDS
OCTO_AGENT_TOKEN
OCTO_ALLOW_SCAN_START
OCTO_API_CORS
OCTO_API_DEPRECATED_AT
OCTO_API_DOCS
OCTO_API_SUNSET_AT
OCTO_API_TLS_CERT
OCTO_API_USERS
OCTO_ARTIFACT_BACKEND
OCTO_ARTIFACT_CACHE_DIR
OCTO_ARTIFACT_CACHE_MAX_MB
OCTO_ARTIFACT_CACHE_TTL_SECONDS
OCTO_ARTIFACT_PRESIGN_ENABLED
OCTO_ARTIFACT_PRESIGN_EXPIRES_SECONDS
OCTO_ARTIFACT_S3_ACCESS_KEY_ID
OCTO_ARTIFACT_S3_ADDRESSING_STYLE
OCTO_ARTIFACT_S3_BUCKET
OCTO_ARTIFACT_S3_ENDPOINT_URL
OCTO_ARTIFACT_S3_PREFIX
OCTO_ARTIFACT_S3_REGION
OCTO_ARTIFACT_S3_SECRET_ACCESS_KEY
OCTO_ARTIFACT_S3_SESSION_TOKEN
OCTO_ARTIFACT_S3_VERIFY_TLS
OCTO_ASSET_EVENTS_ENABLED
OCTO_ASSET_GROUPS_BATCH_SIZE
OCTO_ASSET_GROUPS_ENABLED
OCTO_ASSET_GROUPS_INTERVAL_SECONDS
OCTO_ASSET_EVENTS_MAX_PER_RUN
OCTO_ASSET_STALE_DAYS
OCTO_AUDIT_EVENT_RETENTION_DAYS
OCTO_AUTH_EVENT_RETENTION_DAYS
OCTO_BREAK_GLASS_USERS
OCTO_BULK_ACTION_BUDGET_SECONDS
OCTO_CH_INGEST_ENABLED
OCTO_CLICKHOUSE_URL
OCTO_CONFIG
OCTO_DB_MAX_OVERFLOW
OCTO_DB_POOL_SIZE
OCTO_DB_POOL_TIMEOUT
OCTO_ENDPOINT_INVENTORY_CHANGE_RETENTION_DAYS
OCTO_ENDPOINT_INVENTORY_ENABLED
OCTO_ENDPOINT_INVENTORY_MAX_BODY_BYTES
OCTO_ENDPOINT_INVENTORY_MAX_FUTURE_SKEW_SECONDS
OCTO_ENDPOINT_INVENTORY_MAX_IDENTIFIERS
OCTO_ENDPOINT_INVENTORY_MAX_LABELS
OCTO_ENDPOINT_INVENTORY_MAX_SNAPSHOT_AGE_SECONDS
OCTO_ENDPOINT_INVENTORY_MAX_SOFTWARE_ITEMS
OCTO_ENDPOINT_INVENTORY_MAX_STRING_LENGTH
OCTO_ENDPOINT_INVENTORY_RATE_LIMIT_PER_HOUR
OCTO_ENDPOINT_INVENTORY_SNAPSHOT_RETENTION_DAYS
OCTO_ENDPOINT_NATS_EVENTS_ENABLED
OCTO_ENDPOINT_RETENTION_BATCH_SIZE
OCTO_ENDPOINT_RETENTION_ENABLED
OCTO_ENDPOINT_RETENTION_INTERVAL_SECONDS
OCTO_ENDPOINT_STALE_HOURS
OCTO_ENV
OCTO_HSTS_ENABLED
OCTO_IDP_AUTHORITATIVE
OCTO_IDP_GROUPS_CLAIM_REQUIRED
OCTO_IDP_GROUP_MAP
OCTO_INSTANCE_ID
OCTO_JOB_CANCEL_GRACE_SECONDS
OCTO_JOB_EXECUTION_MODE
OCTO_JOB_INGEST_LEASE_SECONDS
OCTO_JOB_LEASE_SECONDS
OCTO_JOB_MAX_ATTEMPTS
OCTO_JOB_REAPER_ENABLED
OCTO_JOB_REAPER_INTERVAL_SECONDS
OCTO_JWT_ALGORITHM
OCTO_JWT_EXPIRE_MINUTES
OCTO_JWT_SECRET
OCTO_JWT_SECRET_PREVIOUS
OCTO_LDAP_BASE_DN
OCTO_LDAP_BIND_DN
OCTO_LDAP_BIND_PASSWORD
OCTO_LDAP_CA_FILE
OCTO_LDAP_CONNECT_TIMEOUT_SECONDS
OCTO_LDAP_DEFAULT_ROLE
OCTO_LDAP_DEFAULT_TENANT
OCTO_LDAP_EMAIL_ATTRIBUTE
OCTO_LDAP_EMAIL_VERIFIED
OCTO_LDAP_GROUP_ATTRIBUTE
OCTO_LDAP_GROUP_FILTER
OCTO_LDAP_GROUP_SEARCH_BASE
OCTO_LDAP_JIT_PROVISIONING
OCTO_LDAP_START_TLS
OCTO_LDAP_TENANT_ATTRIBUTE
OCTO_LDAP_URL
OCTO_LDAP_USERNAME_ATTRIBUTE
OCTO_LDAP_USER_DN_TEMPLATE
OCTO_LDAP_USER_FILTER
OCTO_LDAP_VERIFY_TLS
OCTO_LICENSE_ENFORCEMENT_ENABLED
OCTO_LICENSE_PUBLIC_KEY
OCTO_LOCAL_LOGIN
OCTO_LOGIN_RATE_LIMIT_ENABLED
OCTO_LOGIN_RATE_LIMIT_IP_MAX_FAILURES
OCTO_LOGIN_RATE_LIMIT_MAX_FAILURES
OCTO_LOGIN_RATE_LIMIT_WINDOW_SECONDS
OCTO_MAX_BODY_BYTES
OCTO_MCP_ALLOWED_ORIGINS
OCTO_MCP_ENABLED
OCTO_METRICS_TENANT_TOP_N
OCTO_METRICS_TOKEN
OCTO_MFA_PHISHING_RESISTANT_PERMISSIONS
OCTO_MFA_PHISHING_RESISTANT_ROLES
OCTO_MFA_REQUIRED_PERMISSIONS
OCTO_MFA_REQUIRED_ROLES
OCTO_MFA_STEPUP_MINUTES
OCTO_MFA_STEPUP_PHISHING_RESISTANT
OCTO_NATS_OUTBOX_BACKLOG_ALERT_SECONDS
OCTO_NATS_OUTBOX_BATCH_SIZE
OCTO_NATS_OUTBOX_ENABLED
OCTO_NATS_OUTBOX_INTERVAL_SECONDS
OCTO_NATS_OUTBOX_MAX_ATTEMPTS
OCTO_NATS_OUTBOX_RETRY_BASE_SECONDS
OCTO_NATS_OUTBOX_RETRY_MAX_SECONDS
OCTO_NATS_URL
OCTO_NOTIFICATION_CHANNELS_ENABLED
OCTO_NOTIFICATION_CHANNEL_MAX_PER_TENANT
OCTO_NOTIFICATION_CHANNEL_TIMEOUT_SECONDS
OCTO_OIDC_CACHE_TTL_SECONDS
OCTO_OIDC_CLIENT_ID
OCTO_OIDC_CLIENT_SECRET
OCTO_OIDC_DEFAULT_ROLE
OCTO_OIDC_DEFAULT_TENANT
OCTO_OIDC_HTTP_TIMEOUT_SECONDS
OCTO_OIDC_ISSUER
OCTO_OIDC_JIT_PROVISIONING
OCTO_OIDC_POST_LOGIN_REDIRECT
OCTO_OIDC_REDIRECT_URI
OCTO_OIDC_ROLE_CLAIM
OCTO_OIDC_ROLE_MAP
OCTO_OIDC_SCOPES
OCTO_OIDC_STATE_TTL_SECONDS
OCTO_OIDC_TENANT_CLAIM
OCTO_OIDC_USERNAME_CLAIM
OCTO_OPERATOR_ALLOW_EXTERNAL
OCTO_OPERATOR_API_KEY
OCTO_OPERATOR_BASE_URL
OCTO_OPERATOR_EMBEDDINGS_BASE_URL
OCTO_OPERATOR_EMBEDDINGS_DIMENSIONS
OCTO_OPERATOR_EMBEDDINGS_ENABLED
OCTO_OPERATOR_EMBEDDINGS_MAX_RESPONSE_BYTES
OCTO_OPERATOR_EMBEDDINGS_MODEL
OCTO_OPERATOR_EMBEDDINGS_MODEL_SHA256
OCTO_OPERATOR_EMBEDDINGS_REVISION
OCTO_OPERATOR_EMBEDDINGS_TIMEOUT_SECONDS
OCTO_OPERATOR_ENABLED
OCTO_OPERATOR_MAX_INPUT_CHARS
OCTO_OPERATOR_MAX_OUTPUT_TOKENS
OCTO_OPERATOR_MAX_RESPONSE_BYTES
OCTO_OPERATOR_MODEL
OCTO_OPERATOR_PROVIDER
OCTO_OPERATOR_QUEUE_LIMIT
OCTO_OPERATOR_RUNTIME_MANIFEST_PATH
OCTO_OPERATOR_RUNTIME_MANIFEST_SHA256
OCTO_OPERATOR_TIMEOUT_SECONDS
OCTO_OPERATOR_WORKER_ENABLED
OCTO_OPERATOR_WORKER_LEASE_SECONDS
OCTO_OPERATOR_WORKER_POLL_SECONDS
OCTO_OTEL_EXPORTER_OTLP_ENDPOINT
OCTO_OTEL_SERVICE_NAME
OCTO_OTEL_TRACES_SAMPLER_RATIO
OCTO_OUTPUT_DIR
OCTO_POSTGRES_URL
OCTO_PROVISIONING_KEY_TTL_DAYS
OCTO_PUBLIC_BASE_URL
OCTO_QUOTA_DEFAULT_MAX_ASSETS
OCTO_QUOTA_DEFAULT_MAX_SCANS_PER_MONTH
OCTO_QUOTA_ENFORCEMENT_ENABLED
OCTO_RATE_LIMIT_AGENT_BURST
OCTO_RATE_LIMIT_AGENT_PER_SECOND
OCTO_RATE_LIMIT_ENABLED
OCTO_RATE_LIMIT_LEGACY_AGENTS_PER_ADDRESS
OCTO_RATE_LIMIT_PRINCIPAL_BURST
OCTO_RATE_LIMIT_PRINCIPAL_PER_SECOND
OCTO_RATE_LIMIT_TENANT_BURST
OCTO_RATE_LIMIT_TENANT_PER_SECOND
OCTO_REFRESH_COOKIE_SECURE
OCTO_REPORTS_ENABLED
OCTO_REPORT_DISPATCH_ENABLED
OCTO_REPORT_DISPATCH_INTERVAL_SECONDS
OCTO_REPORT_RETENTION_DAYS
OCTO_REPORT_S3_BUCKETS
OCTO_REPORT_SMTP_FROM
OCTO_REPORT_SMTP_HOST
OCTO_REPORT_SMTP_PASSWORD
OCTO_REPORT_SMTP_PORT
OCTO_REPORT_SMTP_STARTTLS
OCTO_REPORT_SMTP_TIMEOUT_SECONDS
OCTO_REPORT_SMTP_USERNAME
OCTO_REPORT_SMTP_VERIFY_TLS
OCTO_REQUIRE_SIGNED_RESULTS
OCTO_RESULT_SCHEMA_MAX_FILE_BYTES
OCTO_RESULT_SCHEMA_MODE
OCTO_RETENTION_BOUNDS
OCTO_RETRO_MATCH_BATCH_SIZE
OCTO_RETRO_MATCH_ENABLED
OCTO_RETRO_MATCH_INTERVAL_SECONDS
OCTO_RETRO_MATCH_MAX_AGE_DAYS
OCTO_RETRO_MATCH_MAX_EVENTS
OCTO_RETRO_MATCH_TICK_BUDGET_SECONDS
OCTO_RISK_SNAPSHOT_RETENTION_DAYS
OCTO_RISK_SNAPSHOT_RETENTION_ENABLED
OCTO_RISK_SNAPSHOT_RETENTION_INTERVAL_SECONDS
OCTO_RUN_PUBLICATION_INTERVAL_SECONDS
OCTO_RUN_PUBLICATION_MAX_ATTEMPTS
OCTO_RUN_PUBLICATION_ORPHAN_DEADLINE_SECONDS
OCTO_RUN_PUBLICATION_RETRY_BASE_SECONDS
OCTO_RUN_PUBLICATION_RETRY_MAX_SECONDS
OCTO_RUN_PUBLICATION_WORKER_ENABLED
OCTO_RUN_RETENTION_DAYS
OCTO_RUN_RETENTION_ENABLED
OCTO_RUN_RETENTION_INTERVAL_SECONDS
OCTO_SAML_ACS_URL
OCTO_SAML_DEFAULT_ROLE
OCTO_SAML_DEFAULT_TENANT
OCTO_SAML_EMAIL_ATTRIBUTE
OCTO_SAML_EMAIL_VERIFIED
OCTO_SAML_GROUPS_ATTRIBUTE
OCTO_SAML_HTTP_TIMEOUT_SECONDS
OCTO_SAML_IDP_METADATA_PATH
OCTO_SAML_IDP_METADATA_URL
OCTO_SAML_JIT_PROVISIONING
OCTO_SAML_METADATA_CACHE_TTL_SECONDS
OCTO_SAML_REQUIRE_ENCRYPTED_ASSERTION
OCTO_SAML_SIGN_REQUESTS
OCTO_SAML_SLO_URL
OCTO_SAML_SP_ENTITY_ID
OCTO_SAML_SP_PRIVATE_KEY
OCTO_SAML_SP_X509_CERT
OCTO_SAML_STATE_TTL_SECONDS
OCTO_SAML_TENANT_ATTRIBUTE
OCTO_SAML_USERNAME_ATTRIBUTE
OCTO_SCAN_QUEUE_LOCAL_POLL_SECONDS
OCTO_SCAN_QUEUE_MAX_DEPTH
OCTO_SCAN_QUEUE_RETRY_AFTER_SECONDS
OCTO_SCAN_SCOPE_RESOLVE_CHECK
OCTO_SCHEDULER_DISPATCH_ENABLED
OCTO_SCREENSHOT_RETENTION_DAYS
OCTO_SCREENSHOT_RETENTION_ENABLED
OCTO_SCREENSHOT_RETENTION_INTERVAL_SECONDS
OCTO_SERVICE_TOKENS_ENABLED
OCTO_SERVICE_TOKEN_DEFAULT_TTL_DAYS
OCTO_SERVICE_TOKEN_LAST_USED_INTERVAL_SECONDS
OCTO_SERVICE_TOKEN_MAX_TTL_DAYS
OCTO_SESSION_IDLE_MINUTES
OCTO_SLA_ESCALATION_ENABLED
OCTO_SLA_ESCALATION_INTERVAL_SECONDS
OCTO_SLA_ESCALATION_MAX_FINDINGS
OCTO_SOFTWARE_FINDING_MIN_SEVERITY
OCTO_SOFTWARE_MATCH_BATCH_SIZE
OCTO_SOFTWARE_MATCH_ENABLED
OCTO_SOFTWARE_MATCH_INTERVAL_SECONDS
OCTO_SOFTWARE_MATCH_TICK_BUDGET_SECONDS
OCTO_STATE_DIR
OCTO_TARGET_LIST_MAX_BODY_BYTES
OCTO_TENANT_DELETION_GRACE_DAYS
OCTO_TENANT_DELETION_TWO_PERSON
OCTO_TENANT_PURGE_BATCH_SIZE
OCTO_TENANT_PURGE_ENABLED
OCTO_TENANT_PURGE_INTERVAL_SECONDS
OCTO_TENANT_PURGE_UNUSED_STORES
OCTO_TENANT_RLS
OCTO_TICKET_SYNC_BATCH_SIZE
OCTO_TICKET_SYNC_ENABLED
OCTO_TICKET_SYNC_INTERVAL_SECONDS
OCTO_TICKET_SYNC_POLL_INTERVAL_SECONDS
OCTO_TICKET_SYNC_REOPEN_WINDOW_DAYS
OCTO_TICKET_SYNC_RETRY_BASE_SECONDS
OCTO_TICKET_SYNC_RETRY_MAX_SECONDS
OCTO_TRUSTED_PROXIES
OCTO_VERIFICATION_REGROUP_GRACE_SECONDS
OCTO_WEBAUTHN_ORIGINS
OCTO_WEBAUTHN_RP_ID
OCTO_WEBAUTHN_RP_NAME
OCTO_WEBHOOKS_ENABLED
OCTO_WEBHOOK_ALLOW_PRIVATE_TARGETS
OCTO_WEBHOOK_DELIVERY_RETENTION_DAYS
OCTO_WEBHOOK_DISPATCH_BATCH_SIZE
OCTO_WEBHOOK_DISPATCH_ENABLED
OCTO_WEBHOOK_DISPATCH_INTERVAL_SECONDS
OCTO_WEBHOOK_FANOUT_ENABLED
OCTO_WEBHOOK_MAX_ATTEMPTS
OCTO_WEBHOOK_MAX_SUBSCRIPTIONS_PER_TENANT
OCTO_WEBHOOK_RETRY_BASE_SECONDS
OCTO_WEBHOOK_RETRY_MAX_SECONDS
OCTO_WEBHOOK_TIMEOUT_SECONDS
OCTO_WEB_DIST
OCTO_WORDLIST_MAX_BODY_BYTES
OCTO_WORDLIST_MAX_WORDS
OCTO_WORKFLOW_EVENTS_ENABLED
OCTO_WORKFLOW_MARKER_RETENTION_DAYS
```
<!-- END API SETTINGS ENV INDEX -->

</details>


Core deployment variables:

| Variable | Purpose |
|---|---|
| `OCTO_ENV` | `prod` (default) or `dev`. `prod` refuses to start on built-in defaults — see [above](#startup-safety-octo_env) |
| `OCTO_CONFIG` | Scanner YAML path |
| `OCTO_WEB_DIST` | Static Web UI directory served by the API (`web/dist` by default; images set `/app/web/dist`) |
| `OCTO_OUTPUT_DIR` | Per-run output root. With `OCTO_ARTIFACT_BACKEND=local` (the default) this is where runs and reports live; with `s3` the scanner still writes here and the run is published from it |
| `OCTO_STATE_DIR` | Checkpoint and scheduler state, materialised wordlists, and — on the local backend — job inputs |
| `OCTO_JWT_SECRET` | User JWT signing secret. **Required in `prod`**; must be identical across API replicas |
| `OCTO_JWT_ALGORITHM` | JWT signing algorithm. `HS256` is the only accepted value and the default; anything else **refuses startup** in every environment. It used to be read by `api/core/security.py` alone while `Settings` pinned `HS256` regardless, so setting it changed what half the codebase signed with and nothing that verified ([#312](https://github.com/onixus/Shapoclyack/issues/312)). Widening this is a key-management change (RS256/EdDSA needs key material, a `kid` and a rotation path), not a configuration one |
| `OCTO_AGENT_JWT_SECRET` | Signing secret for **agent** JWTs, separate from `OCTO_JWT_SECRET` ([#312](https://github.com/onixus/Shapoclyack/issues/312)). Optional: when unset it is derived from `OCTO_JWT_SECRET` with HKDF-SHA256, so an upgrade needs no new variable and the two audiences still get different key material. Set it explicitly to rotate the fleet's tokens without invalidating console sessions, or to keep the key an agent host could leak away from the one that signs admin sessions. Must be identical across API replicas; changing it invalidates every agent JWT at once, and sensors (and endpoint Agents) re-exchange their provisioning key within `OCTO_AGENT_JWT_EXPIRE_MINUTES` (immediately, if they meet a `401` before that) |
| `OCTO_MASTER_KEY` | Key-encryption key for the secrets stored in Postgres — the webhook HMAC key and the header values that carry a tracker API token ([#310](https://github.com/onixus/Shapoclyack/issues/310)), and the TOTP seeds in `users.mfa_secret` ([#315](https://github.com/onixus/Shapoclyack/issues/315)). 32 bytes as base64 or hex (`openssl rand -base64 32`); must be identical across API replicas. **Required in `prod`** once any such secret is stored — at startup for the rows already there, and on every write for the rows that come later. Unset, `dev` writes the values as typed with a warning. Replacing it without the step below makes every stored secret unreadable — see [operations.md § Secrets at rest](operations.md#secrets-at-rest) |
| `OCTO_MASTER_KEY_PREVIOUS` | Comma- or space-separated keys that may still **decrypt**, for the overlap window of a rotation. Rows name the key that opens them, so old and new coexist; drop this once `python -m api.db.reencrypt_secrets --rotate` reports nothing left on the old key |
| `OCTO_MASTER_KEY_PROVIDER` | Where the KEK lives: `local` (default, `OCTO_MASTER_KEY`) is the only one implemented. `vault-transit`, `aws-kms` and `gcp-kms` name the interface that exists for them and **refuse startup** — the alternative, falling back to a local key, would be an install that believes it uses a KMS and does not |
| `OCTO_JWT_SECRET_PREVIOUS` | Comma-separated list of **retired** console signing keys, still accepted while the tokens they signed expire ([#314](https://github.com/onixus/Shapoclyack/issues/314)). Nothing is ever signed with one. Without it, rotating `OCTO_JWT_SECRET` signs the whole console out at the moment of the rollout. Empty is the normal state: a rotation adds one entry and the next deploy removes it — see [operations.md](operations.md#rotating-the-jwt-signing-key). Listing the shipped development secret, or repeating the current `OCTO_JWT_SECRET`, **refuses startup** in `prod` |
| `OCTO_AGENT_JWT_SECRET_PREVIOUS` | The same window for the agent key, and consulted **only** when `OCTO_AGENT_JWT_SECRET` is set explicitly. While the agent key is derived, the retired operator keys derive the retired agent keys, so one list rotates both audiences |
| `OCTO_JWT_EXPIRE_MINUTES` | **Absolute** lifetime of a console sign-in (default `480` — 8 hours). Until the refresh-token half of [#314](https://github.com/onixus/Shapoclyack/issues/314) this was the access token's own lifetime; it is now the end of the session family that refresh tokens extend, and refreshing never moves it — eight hours after the password (or the SSO round trip), the user signs in again. The name is kept so an installation that set it keeps the session length it chose. Floored at 1 |
| `OCTO_ACCESS_TOKEN_EXPIRE_MINUTES` | Lifetime of one console access token (default `15`). It is the bearer token in browser local storage, so this is how long a copy lifted out of the browser works on its own; the console renews it through `POST /api/auth/refresh` while the user is active. Capped by what is left of `OCTO_JWT_EXPIRE_MINUTES`. **Behaviour change:** a script that logs in with a password and reuses the token for hours now gets fifteen minutes — call `POST /api/auth/refresh` with the cookie, or (better) use a [service token](api-and-rbac.md#service-tokens). Floored at 1 |
| `OCTO_SESSION_IDLE_MINUTES` | Idle timeout (default `30`; `0` turns it off). A refresh more than this long after the previous one — or after the sign-in — is refused and the session ends. Must be **longer** than `OCTO_ACCESS_TOKEN_EXPIRE_MINUTES`, otherwise startup is refused in every environment: the console refreshes once per access token, so a shorter timeout signs out people who are working. The console itself only refreshes after user activity, so an unattended console is let go when its access token runs out; this value is the server-side bound that holds whatever the client does. See [api-and-rbac.md](api-and-rbac.md#refresh-tokens-and-the-idle-timeout) |
| `OCTO_REFRESH_COOKIE_SECURE` | `Secure` attribute on the refresh-token cookie. Default `true` in `prod`, where `false` **refuses startup**; default `false` in `dev`, like `OCTO_HSTS_ENABLED` — a lab stand reached over plain http at a LAN address (browsers already treat `localhost` as secure) would otherwise never get the cookie back, and every session would end with its first access token |
| `OCTO_API_USERS` | **One-time bootstrap only** since #156. Accounts live in the Postgres `users` table; this JSON list is imported on a first start with an empty table and ignored afterwards. Manage accounts through `/api/users` — see [api-and-rbac.md](api-and-rbac.md#console-accounts) |
| `OCTO_API_CORS` | Comma-separated allowed origins. **Must not be `*` in `prod`** |
| `OCTO_PUBLIC_BASE_URL` | The URL this installation is reached at from outside, e.g. `https://shapoclyack.example.com`. **Required in `prod`.** Everything that hands an operator or a target host a link back to the API is built from it: the install one-liner, the container and Kubernetes snippets, and the `OCTO_API_URL` the SSH push writes into `agent.env`. Never taken from the request's `Host` header, which the caller writes. Under `OCTO_ENV=dev` an unset value falls back to the request URL so a laptop needs no extra variable |
| `OCTO_POSTGRES_URL` | Primary database connection. **Required in `prod`** — an unset value or a `sqlite://` URL refuses startup, see [above](#startup-safety-octo_env). Falls back to a local SQLite file only under `OCTO_ENV=dev` |
| `OCTO_DB_POOL_SIZE` | Connections the SQLAlchemy pool keeps open to Postgres, per API process (default `5`). This is **per replica**: `max_connections` on the server is one shared budget, so a profile that scales the API multiplies this by the replica count — see [high-availability.md](high-availability.md#connection-pool-sizing) ([#335](https://github.com/onixus/Shapoclyack/issues/335)). Floored at 1, and `OCTO_DB_POOL_SIZE + OCTO_DB_MAX_OVERFLOW` is floored at 4 — three connections are held for the life of the process by the leader locks of the schedule dispatcher, the report dispatcher and the software-match worker, so a smaller pool leaves a worker unable to become leader at all. Ignored by the `dev` SQLite fallback, which has no connection queue |
| `OCTO_DB_MAX_OVERFLOW` | Extra connections the pool may open above `OCTO_DB_POOL_SIZE` under load, closed again when returned (default `10`). Counts against the same server budget |
| `OCTO_DB_POOL_TIMEOUT` | Seconds a request waits for a free pooled connection before failing (default `30`, floored at 1). Without a bound, a saturated pool is a request that never returns instead of one that fails with a cause |
| `OCTO_TENANT_RLS` | Postgres row-level security as the second line of tenant isolation ([#311](https://github.com/onixus/Shapoclyack/issues/311)). `enforce` (default, every environment): every transaction of a tenant-scoped request assumes the `shapoclyack_tenant` role and names its tenant, so a query that forgot its `WHERE tenant_id` still sees only that tenant's rows, and a request that reads a tenant table before any guard declared its tenant fails; startup **refuses** when the database cannot enforce it (role missing or not assumable, a tenant table without its policy). `off`: no transaction switches role — the behaviour before migration `0067`, logged as a warning on every `prod` start; the kill switch, needing no migration rollback. Any other value refuses startup. Workers, CLI tools and platform-admin requests are unaffected either way — see [tenant-isolation.md](tenant-isolation.md) |
| `OCTO_NATS_URL` | JetStream connection; empty disables NATS — and on a network whose only egress is an HTTP proxy, empty is the right value: no proxy carries NATS, and the sensor then polls the HTTP claim instead ([network-requirements.md](network-requirements.md#nats-and-proxies)). `tls://` selects TLS; `wss://` is NATS over WebSocket on 443, which needs `aiohttp` on the agent host. Job offers go to `jobs.scan.{tenant}` and each tenant has its own durable consumer `octo-agents-{tenant}` — see [operations.md](operations.md#per-tenant-job-stream) |
| `OCTO_NATS_TLS_CA` | PEM bundle used to verify the NATS server. Only needed for a privately issued certificate (cert-manager with an in-cluster issuer); a publicly issued one is verified against the system trust store with no variable at all |
| `OCTO_NATS_TLS_CERT` | Client certificate presented to NATS (mTLS). Requires `verify_and_map: true` server-side, with the certificate CN equal to the NATS username |
| `OCTO_NATS_TLS_KEY` | Private key for `OCTO_NATS_TLS_CERT` |
| `OCTO_NATS_TLS_HOSTNAME` | Name the server certificate is verified against, when it differs from the host in `OCTO_NATS_URL` (a broker issued for its in-cluster Service name but dialed by a sensor at a public address). Never a way to skip verification — hostname checking and certificate verification stay on |
| `OCTO_NATS_OUTBOX_*` | The durable record of publications the broker refused, and the reconciler that replays them once it is back. This is what lets NATS be a non-blocking readiness check — see the table under [NATS outbox](#nats-outbox) below and [operations.md](operations.md#nats-outbox) |
| `OCTO_CLICKHOUSE_URL` | ClickHouse HTTP connection; empty disables the client and the ingest worker. TLS follows the **scheme**, not the port — `https://…` connects with certificate verification on any port, anything else is plaintext |
| `OCTO_CH_INGEST_ENABLED` | Enable analytical ingest worker |
| `OCTO_JOB_EXECUTION_MODE` | `local` (the API runs the scanner as a subprocess) or `agent` (jobs are queued for sensors to claim). The Kubernetes manifests set `agent`: the API pod holds no raw-socket capability, and the in-cluster scanner-executor claims the jobs ([k8s-hardening.md](k8s-hardening.md), #338) |
| `OCTO_AGENT_TOKEN` | **Deprecated, refused in `prod` from 2027-03-01.** Legacy shared bearer token for sensors; every sensor holding it is `tenant_id=default`. Use per-tenant provisioning keys instead |
| `OCTO_AGENT_JWT_EXPIRE_MINUTES` | Lifetime of the agent JWT a provisioning key is exchanged for (default `120`). A sensor re-exchanges its key when the token expires, so this bounds how long a token lifted off a sensor host outlives the key being revoked |
| `OCTO_PROVISIONING_KEY_TTL_DAYS` | Days a newly minted provisioning key stays exchangeable (default `90`; `0` mints perpetual keys, [#308](https://github.com/onixus/Shapoclyack/issues/308)). Applied at mint time only — changing it does not move the expiry of a key already handed to an installer, and **keys minted before this variable existed have no expiry and never gain one**. An exchange past `expires_at` answers `401`, the same message as an unknown or revoked key; `GET /api/tenants/{tenant_id}/provisioning-keys` reports `expires_at` and an `expires_soon` flag (14 days) so the ones to rotate can be found |
| `OCTO_AGENT_STALE_SECONDS` | How long after its last heartbeat a sensor is reported `stale` (default `120`). Nothing is stored: the state is computed from `last_seen_at` at read time, so lowering it takes effect on the next request. It also decides the `agent_offline` event ([#349](https://github.com/onixus/Shapoclyack/issues/349)), and there it has a second effect: a sensor is called *recovered*, and its offline alert closed, only after twice this long of unbroken heartbeats. Setting it below twice the sensor's heartbeat interval (60s, `HEARTBEAT_INTERVAL_SECONDS` in `agent/worker.py`) makes every sensor look stale between beats |
| `OCTO_AGENT_MIN_VERSION` | Lowest sensor version allowed to claim jobs (default empty — no floor, [#363](https://github.com/onixus/Shapoclyack/issues/363)). A sensor below it gets `426 Upgrade Required` on `POST /api/agent/jobs/claim` and the reason in its heartbeat response, but keeps registering and heartbeating so it stays visible in the fleet view — which is where the hosts needing an upgrade are found. Versions are ordered the way `dpkg` orders them, so `0.3.2.1` < `0.44-0907` and a `-beta1` of the required release is not below it. A version this installation cannot parse — including a sensor too old to report one — is treated as below any floor. `GET /api/agent/bundle` returns it as `min_version`, and the sensor's updater (`python -m agent.update`) refuses to install a bundle below it — or below this variable set in the sensor's own `agent.env`, whichever is higher |
| `OCTO_VERIFICATION_REGROUP_GRACE_SECONDS` | How long a finding's observing sensor group may go without a live sensor (scanner kind, heartbeat within `OCTO_AGENT_STALE_SECONDS`, not below `OCTO_AGENT_MIN_VERSION`) before **Verify** sends the re-scan to any sensor of the tenant instead (default `3600`, [#451](https://github.com/onixus/Shapoclyack/issues/451)). Measured from the newest heartbeat of such a sensor in the group, or from the group's creation if it never had one. Inside it **Verify** answers `409` "no live sensor right now … retry": a sensor restarting is not a group gone, and the fallback looks from another network path, so a refusal from there cannot close the finding (`vantage_differs`). `0` reroutes at once; empty means the default; a negative value refuses startup. A deleted group always reroutes. See [vulnerability-lifecycle.md](vulnerability-lifecycle.md) |
| `OCTO_AGENT_BUNDLE_DIR` | Directory holding the **signed sensor bundle** served at `GET /api/agent/bundle` and `/api/agent/bundle/download` (default empty — no bundle, both answer `404`; [#363](https://github.com/onixus/Shapoclyack/issues/363)). It holds the three files the publish job archives: `sensor-bundle.json`, `sensor-bundle.json.sig` and the `shapoclyack-sensor-<version>.tar.gz` the manifest names. Read on every request, so replacing the files publishes a new bundle without a restart. The API checks only that the archive matches the manifest's size and sha256 (`503` with the reason otherwise); it does **not** check the signature and is not trusted to — each sensor verifies it against the release key pinned in its own package. Every API replica needs the same files. See [operations.md](operations.md#sensor-bundle-updates) |
| `OCTO_AGENT_AUTO_UPDATE` | `false` by default. Read by the **sensor's updater** (`python -m agent.update --auto`), not the API or the worker: with `--auto` and anything but `true` the updater exits without doing anything. Nothing runs `--auto` unless an operator installs a timer for it, so automatic updates are **off twice over** — see [operations.md](operations.md#sensor-bundle-updates) |
| `OCTO_AGENT_BUNDLE_PUBKEY_FILE` | PEM public key (ECDSA P-256, as `cosign generate-key-pair` makes) the sensor's updater verifies bundles with **instead of** the release key compiled into `agent/update.py`. Read by the **sensor's updater** from its process environment only — not from `agent.env`, which the sensor's own account can write, and never from the API. For an installation that builds and signs its own bundles; leave unset to trust only Shapoclyack releases |
| `OCTO_AGENT_UPLOAD_RATE_LIMIT_KBPS` | Shape the sensor's results upload to this many KiB/s (default `0` — no limit, [#359](https://github.com/onixus/Shapoclyack/issues/359)). Read by the **sensor** (`agent/worker.py`), not the API. The archive is throttled as it is read off disk, so this bounds the wire rate; the bucket holds one second's worth, so a burst up to the rate leaves immediately and only a sustained stream is held back. On a branch office's uplink an unshaped run archive is what makes the site's voice traffic stutter after every scan |
| `OCTO_AGENT_PROVISIONING_KEY_FILE` | Path of a file holding the sensor's provisioning key, read again on every exchange (or `--provisioning-key-file`; wins over `OCTO_AGENT_PROVISIONING_KEY`). Read by the **sensor** (`agent/worker.py`), not the API. What the Kubernetes scanner-executor uses ([#338](https://github.com/onixus/Shapoclyack/issues/338)): a rotated Secret reaches the next exchange without a restart, and the key is not in the environment the scanner and its tools inherit — the worker starts the scan without its own `OCTO_AGENT_*`/`OCTO_NATS_*` variables either way. [k8s-hardening.md § Key expiry and rotation](k8s-hardening.md#key-expiry-and-rotation) |
| `OCTO_AGENT_UPLOAD_TIMEOUT` | How long the sensor waits for the API's answer to a results upload, in seconds (default `900`). Read by the **sensor** (`agent/worker.py`), not the API. Separate from `--timeout` because the API answers this one call when it has finished *ingesting*, not when the bytes are in: at the ordinary 60s socket timeout every ingest longer than a minute read as a dead connection, and the client answered it by sending the whole archive again — the site's uplink spent twice over to be told the first copy is still being processed. Keep it at or above the API's `OCTO_JOB_INGEST_LEASE_SECONDS` |
| `OCTO_AGENT_RUN_RETENTION_HOURS` | How long the sensor keeps a run directory (`<OCTO_OUTPUT_DIR>/runs/<run_id>`) that the API did **not** acknowledge — the scan failed and sent no archive, the upload failed, or the API refused the result — before removing it (default `72`; `0` = no age limit). Read by the **sensor** (`agent/worker.py`, `agent/run_retention.py`), not the API; unrelated to the API's own `OCTO_RUN_RETENTION_DAYS`. A run whose archive the API acknowledged is removed at the end of its job regardless of this setting, together with its `<state_dir>/runs/<run_id>`. Three kinds of run are never removed by any limit: the run in progress; the partial results of a cancelled scan the API has not acknowledged yet, for an hour ([#360](https://github.com/onixus/Shapoclyack/issues/360) — the API still takes them late); and the run the scanner's `latest_run.json` names, which the next scan diffs against (its `diff.json` is where asset events and their webhooks come from, and `--delta` reads it), so one acknowledged run stays on disk until the next replaces it. The sweep runs at startup (before the sensor reaches the API), after every job and every 15 minutes while idle. Where `runs/_tenants` exists the directory is shared with an API's local artifact store, and only runs this sensor executed are removed |
| `OCTO_AGENT_RUN_MAX_BYTES` | Size budget for `<OCTO_OUTPUT_DIR>/runs` on the sensor, in bytes of file content (default `5368709120` — 5 GiB; `0` = no size limit). Past it the oldest removable runs are removed first until the total is under it again. The three protected kinds above are not removed to meet it, so the directory can exceed the budget by the run in progress, the baseline and owed partial results; that is logged. On Kubernetes keep it below the sensor volume's `emptyDir` `sizeLimit` with room for one full run |
| `OCTO_AGENT_RESULTS_MAX_BODY_BYTES` | Hard request-body cap on `POST /api/agent/jobs/{job_id}/results`, read from `Content-Length` before the multipart body is buffered (default `134217728` — 128 MiB). A length-less upload is answered `411` |
| `OCTO_AGENT_RESULTS_MAX_CONCURRENT_INGESTS` | Result uploads this replica ingests at the same time (default `4`). Ingestion — SQL, the NATS publish, archive extraction, artifact writes, projection updates — is synchronous and runs on a worker thread; this is the ceiling on those threads, and with them on database connections and simultaneous extractions. Raising it past `OCTO_DB_POOL_SIZE` + `OCTO_DB_MAX_OVERFLOW` buys nothing: the extra ingests queue on the connection pool instead |
| `OCTO_AGENT_RESULTS_INGEST_MAX_WAITING` | Uploads allowed to queue for one of those slots (default `8`). This is a **memory** bound, not a fairness knob: a waiting upload is holding its whole archive in RAM, so the worst case in flight is `(concurrent + waiting) × OCTO_AGENT_RESULTS_MAX_BODY_BYTES` — 1.5 GiB at the defaults, if every sensor sent a maximum-size archive at once. Beyond the ceiling an upload is answered `503` with `Retry-After` rather than buffered |
| `OCTO_AGENT_RESULTS_INGEST_WAIT_SECONDS` | How long a queued upload waits for a slot before that same `503` (default `25`; `0` waits indefinitely). Keep it below the sensor's own request timeout, or the answer arrives after the sensor stopped listening and the retry is charged the whole upload again |
| `OCTO_REQUIRE_SIGNED_RESULTS` | `false` | API. Whether a results upload must carry a valid ed25519 signature from its sensor ([#366](https://github.com/onixus/Shapoclyack/issues/366), [operations.md](operations.md#sensor-result-integrity-schemas-and-signatures)). `false` — an upload with no signature from a sensor that has **no key registered** (an older sensor) is accepted with a warning in the log and `octo_result_integrity_total{check="signature",outcome="unsigned"}`; `true` — it is refused and the job closed `failed` with the reason. A sensor that **has** a key registered must always sign, and a signature that is present but wrong is refused: both in either mode |
| `OCTO_RESULT_SCHEMA_MAX_FILE_BYTES` | `268435456` (256 MiB) | API. Largest single core JSON artifact (`summary.json`, `vulnerabilities.json`, …) the schema check will parse; all of them together are bounded by the 512 MiB archive limit. A larger file is refused in every mode except `off`: this protects memory, not shape. Parsing holds roughly 5-10x the file in memory, and up to `OCTO_AGENT_RESULTS_MAX_CONCURRENT_INGESTS` (default 4) uploads parse at once, so on an API pod with a small memory limit lower this (e.g. `67108864`) or the concurrency |
| `OCTO_RESULT_SCHEMA_MODE` | `warn` | API. What a run archive whose core artifacts (`run_meta.json`, `summary.json`, `vulnerabilities.json`, `findings.json`, `alive_hosts.json`, …; present files only) fail their schema does. `warn` (the default for the first release) — a *shape* problem is accepted, counted as `outcome="warned"`, logged and audited as `results.schema_warned`, while a file that cannot be read safely (not JSON, nested too deeply, over the size cap) is refused as in `enforce`; `enforce` — refused (`422`), the job closed `failed` with the file and the offending path in `jobs.error`; `off` — not checked. Move to `enforce` once `warned` has stayed at zero for a release cycle (operations.md). Unknown properties and unknown files are always allowed; a misspelt value falls back to `warn` |
| `OCTO_AGENT_RESULT_SIGNING` | *(on)* | Sensor. `off`/`false` stops the sensor generating and using a result-signing key; its archives then go up unsigned |
| `OCTO_AGENT_RESULT_KEY_FILE` | next to `OCTO_AGENT_ID_FILE`, else `~/.shapoclyack-sensor/result-signing.key` | Sensor. Where the sensor keeps its ed25519 private key (PEM, created on first start with mode `0600`; on a volume with `fsGroup` the kubelet makes it group-writable, so `0660` inside the pod). **It must be on storage that survives the pod or container** — the Kubernetes manifests mount a PVC for it; under an `emptyDir` `$HOME` every restart makes a new key, which the API refuses (and closes the job) until an operator resets the pinned one. If the file cannot be created or read the sensor logs a warning and uploads unsigned |
| `OCTO_AGENT_METRICS_ADDR` | *(empty — off)* | Sensor. `host:port` for the sensor's `GET /healthz` and `GET /metrics` (Prometheus text), e.g. `127.0.0.1:9108`. A non-loopback address is refused at start-up unless `OCTO_AGENT_METRICS_TOKEN` is set. A bad value is logged and the sensor runs without the endpoint |
| `OCTO_AGENT_METRICS_TOKEN` | *(empty)* | Sensor. When set, `/metrics` requires `Authorization: Bearer <token>`; `/healthz` stays open for orchestrator probes |
| `OCTO_AGENT_DEPLOY_SSH_PORTS` | TCP ports the SSH push deployer and its host-key probe may dial (default `22,2222`, #240). Both open a connection to a host and port taken from the request body, which over an open range makes the probe a port scanner with a tidy response format. Name the port here if your fleet listens elsewhere; `*` restores the full range. A value that is not a port list refuses startup rather than narrowing the list silently |
| `OCTO_AGENT_DEPLOY_ENFORCE_SCAN_SCOPE` | Require a deployment target to sit **inside** the tenant's approved scan scope, not merely outside its denied ranges (default `false`, #240 / #226). Off, the scope's *prohibitions* still apply — a host a tenant was told not to touch is not reachable by SSH from this API either. On is a stricter claim than most fleets can make: a sensor on a management host that scans a customer range is the ordinary MSSP shape, and with this set that deployment is refused |
| `OCTO_HTTPS_PROXY` | Proxy for outgoing `https://` requests, in API **and** sensor ([#359](https://github.com/onixus/Shapoclyack/issues/359)): webhook and ticket delivery, OIDC, advisory feeds, and every call the sensor makes. `[http://][user:pass@]host[:port]` — the proxy URL itself must be `http://`, and no SOCKS. `https://` is refused rather than accepted and downgraded: the hop to the proxy is never wrapped in TLS here, so it would promise an encrypted hop that does not exist while `Proxy-Authorization: Basic` went out in the clear. Falls back to `HTTPS_PROXY`/`https_proxy` when unset; the prefixed name exists so a pod can override a cluster-wide injection meant for something else. HTTPS *through* it is a `CONNECT` tunnel, so the receiver's certificate is still verified against its own name |
| `OCTO_HTTP_PROXY` | The same for `http://` targets; falls back to the **lowercase** `http_proxy` only. Uppercase `HTTP_PROXY` is deliberately **not** read: a CGI-shaped environment derives it from an incoming `Proxy:` request header, so it is the one name an untrusted caller can write (httpoxy) — which is why curl reads only the lowercase spelling too. Only this direction is affected; no request header spells `HTTPS_PROXY` |
| `OCTO_NO_PROXY` | Comma-separated exemptions, falling back to `NO_PROXY`/`no_proxy`. `*` bypasses everything; a bare name matches it and its subdomains (`example.com` covers `api.example.com` but not `notexample.com`); `host:port` pins the port; a CIDR matches an address literal inside it. An exempted webhook keeps the pinned direct dial from #151 |
| `OCTO_CA_BUNDLE` | PEM file **added to** the system trust store — for outgoing HTTPS, the SMTP relay and the NATS connection alike. This is what a TLS-inspecting proxy's internal root goes in; verification is never turned off, and public receivers reached without the inspector keep verifying. A path that does not exist, or a file that is not a PEM bundle, is a hard error rather than a silent fallback to the system store. Read by API and sensor |
| `OCTO_HSTS_ENABLED` | Send `Strict-Transport-Security` on every response. Defaults to on under `OCTO_ENV=prod` and off under `dev`, since a browser that picks the header up from `http://localhost` pins itself to HTTPS for a year |
| `OCTO_API_DOCS` | `enabled` or `disabled` — whether `/docs`, `/redoc` and `/openapi.json` are mounted ([#319](https://github.com/onixus/Shapoclyack/issues/319)). Defaults to `disabled` under `OCTO_ENV=prod` and `enabled` under `dev`: the schema names every route, its parameters and every field an answer carries, which is a map of the installation for anyone who can reach it. Disabled means the routes do not exist, so they answer `404` — or, where the console bundle is served from the same process, its own 404 page. An unrecognised value warns and reads as `disabled` |
| `OCTO_API_DEPRECATED_AT` / `OCTO_API_SUNSET_AT` | Optional `/api/v1` deprecation schedule, set together as ISO 8601 timestamps with a timezone (e.g. `2026-10-15T00:00:00Z`), the sunset at least twelve months after the deprecation. When set, unversioned `/api` responses carry `Deprecation` and `Sunset` headers ([API versioning](api-versioning.md)). An invalid value refuses startup with an error naming the variable |
| `OCTO_METRICS_TENANT_TOP_N` | Per-tenant series on `/metrics` (`octo_tenant_open_findings`, `octo_tenant_sla_breached_findings`, `octo_tenant_scans_finished_24h`), default `0` = none. The N active tenants with the most open findings when the hour began keep their id as the `tenant` label — so every replica names the same ones and the set changes only on the hour; all others are summed into `_other`. Capped at 50 (a larger value is clamped, with a warning), which bounds the label at 51 values. Under `prod` it requires `OCTO_METRICS_TOKEN` — the series name tenants — and the start is refused without it. See [observability.md](observability.md#per-tenant-series) |
| `OCTO_METRICS_TOKEN` | Bearer token `GET /metrics` demands when set; unset leaves the endpoint open. The series name every route, the queue depth and login outcomes, so an installation whose `/metrics` is reachable from outside the cluster should set it — a `prod` start without it logs a warning rather than refusing, since most scrapers run inside. The scraper sends `Authorization: Bearer <token>`; for the Prometheus Operator that is `bearerTokenSecret` in `k8s/shapoclyack/examples/servicemonitor.example.yaml`. The comparison is constant-time |
| `OCTO_INSTANCE_ID` | Identity of this API replica in the shared job queue; defaults to the hostname. Only local-mode jobs owned by this identity are failed as orphans on startup |
| `OCTO_ALLOW_SCAN_START` | Permit job creation from API/UI |
| `OCTO_LICENSE_ENFORCEMENT_ENABLED` | When `true`, a missing, expired or not-yet-valid product license blocks new scan starts and gated features (Lariska, Brand Watch). Defaults to `false` so existing installs and CI keep working without a license file ([ADR 0007](adr/0007-product-licensing.md)). Gates re-verify the stored document against `OCTO_LICENSE_PUBLIC_KEY` |
| `OCTO_LICENSE_PUBLIC_KEY` | Base64 Ed25519 public key that pins which offline generator signatures `POST /api/license` accepts. Required for every upload and for trusting an installed document; empty refuses upload and fails closed if a row is already active — see `tools/license_gen` |
| `OCTO_SCAN_SCOPE_RESOLVE_CHECK` | Resolve requested scan domains at admission and refuse the ones whose current addresses fall in a range the tenant's approved scope denies (default `true`, #226). Only runs when the scope has deny ranges; a lookup that does not answer within 3s leaves the name checked as a string and is logged. Turn it off only where the API cannot resolve names at all |
| `OCTO_ASSET_STALE_DAYS` | Age threshold for stale assets |
| `OCTO_ASSET_GROUPS_ENABLED` | Run this replica's leader-elected dynamic-group reconciler (default `true`); API remains available when disabled. See [dynamic asset groups](dynamic-asset-groups.md). |
| `OCTO_ASSET_GROUPS_INTERVAL_SECONDS` | Reconciliation interval in seconds (default `30`, minimum `5`); each tick advances one persisted asset page per tenant. |
| `OCTO_ASSET_GROUPS_BATCH_SIZE` | Assets per tenant per tick (default `200`, clamped to `1–500`); cursor resumes after restart. |
| `OCTO_ASSET_EVENTS_ENABLED` | Publish asset-level events to `events.asset.{tenant}.{kind}` after each run (default `true`; inert without `OCTO_NATS_URL`) |
| `OCTO_ASSET_EVENTS_MAX_PER_RUN` | Per-run publish cap (default `1000`); the overflow is logged and counted, and `diff.json` always keeps the full set |

### NATS outbox

A broker outage no longer unreadies an API replica (P2 of the 2026-09-18
architecture review). What it must not do instead is hide the analytical
projection falling behind, which is what the `nats_outbox` table and its
reconciler are for: the ingest message NATS refused is written down and
republished when the broker returns.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_NATS_OUTBOX_ENABLED` | `true` | Record a publication the broker refused in the `nats_outbox` table and republish it when NATS returns. **This is what lets NATS be a non-blocking readiness check.** With it off there is nowhere to write a refused message down, so the publication that owns the bus hop fails instead of closing: the run's `run_publications` row retries, ends `dead` and takes the run's own projections with it. That is the one configuration in which a broker outage still costs a scan — loudly rather than silently, but it costs it. See [operations.md § NATS outbox](operations.md#nats-outbox) |
| `OCTO_NATS_OUTBOX_INTERVAL_SECONDS` | `30` | How often this replica drains the due end of the outbox. Floored at 1 |
| `OCTO_NATS_OUTBOX_BATCH_SIZE` | `10` | Entries republished per tick. Small on purpose, unlike the webhook dispatcher's 50: one ingest entry carries a run archive, so a batch is megabytes held in the process at once. Split between `kind=ingest` (`floor(n/2)`) and asset events (the rest), unused slots going to the other kind; `1` is plain FIFO across kinds — see `docs/operations.md` |
| `OCTO_NATS_OUTBOX_MAX_ATTEMPTS` | `20` | Republish attempts before an entry goes `dead` and waits for an operator (`nats_outbox.requeue_dead`). At the default backoff that is close to four hours of retrying |
| `OCTO_NATS_OUTBOX_RETRY_BASE_SECONDS` | `15` | First backoff after a failed republish; doubles per attempt |
| `OCTO_NATS_OUTBOX_RETRY_MAX_SECONDS` | `900` | Cap on that backoff |
| `OCTO_NATS_INGEST_DEDUPE_SECONDS` | `86400` | JetStream duplicate window on the `INGEST` stream, clamped to `OCTO_NATS_INGEST_MAX_AGE_SECONDS` unless that is `0` (unbounded retention), which does **not** switch dedupe off. Wide enough to cover the whole retry schedule above: a publish whose ack timed out after the server stored it is a genuine duplicate on replay, and JetStream's own 2-minute default is shorter than a single backoff |
| `OCTO_NATS_OUTBOX_BACKLOG_ALERT_SECONDS` | `300` | How long a publication may stay unrecovered before `/readyz` and `/api/health` report `nats_outbox: error` and call the installation degraded. Longer than a broker restart, shorter than an outage nobody should have to find by hand |

The unrecovered backlog is the `nats_outbox` check on `/readyz` and
`/api/health` and the `octo_nats_outbox_backlog` gauge; draining it is
[operations.md § NATS outbox](operations.md#nats-outbox).

Outbound webhooks (see
[architecture.md](architecture.md#outbound-webhooks)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_WEBHOOKS_ENABLED` | `true` | Register `/api/webhooks` and consume asset events. Off means no subscriptions, no deliveries, no endpoints |
| `OCTO_WEBHOOK_DISPATCH_ENABLED` | `true` | Run the delivery loop in *this* replica. Off keeps the API surface (subscriptions, DLQ, audit trail) while confining outbound HTTP to selected replicas |
| `OCTO_WEBHOOK_FANOUT_ENABLED` | `true` | Run the JetStream fan-out consumer in *this* replica (events → delivery rows). Independent of dispatch since #153; see [deployment modes](architecture.md#webhook-deployment-modes) |
| `OCTO_WEBHOOK_MAX_ATTEMPTS` | `6` | Attempts, including the first, before a delivery is dead-lettered |
| `OCTO_WEBHOOK_RETRY_BASE_SECONDS` | `30` | First backoff; doubles per attempt |
| `OCTO_WEBHOOK_RETRY_MAX_SECONDS` | `3600` | Backoff cap |
| `OCTO_WEBHOOK_TIMEOUT_SECONDS` | `10` | Per-request timeout. A receiver needing longer is doing work in the request instead of queueing it |
| `OCTO_WEBHOOK_DISPATCH_INTERVAL_SECONDS` | `5` | How often the due end of the queue is drained |
| `OCTO_WEBHOOK_DISPATCH_BATCH_SIZE` | `50` | Deliveries claimed per tick |
| `OCTO_WEBHOOK_DELIVERY_RETENTION_DAYS` | `30` | Platform default: age past which delivered/dead rows are pruned; `0` keeps them for tenants without an override of their own (#332 — a tenant's window is still applied). Pending rows are never pruned. Swept by the dispatcher, so it has no switch of its own |
| `OCTO_WEBHOOK_ALLOW_PRIVATE_TARGETS` | `false` | Allow webhook URLs resolving to loopback/private/link-local addresses. Needed for an on-cluster receiver; it also removes the SSRF guard, so scope it to installations where operators are trusted with internal reachability |
| `OCTO_WEBHOOK_MAX_SUBSCRIPTIONS_PER_TENANT` | `20` | Bound on how much fan-out one event can cause |

### Notification channels

Where a **finished run** is announced, per tenant
([#351](https://github.com/onixus/Shapoclyack/issues/351)). Managed through
`POST /api/notification-channels` — see
[api-and-rbac.md](api-and-rbac.md#notification-channels) — not through
environment variables, because the destination is a property of a tenant and
not of the installation.

Five kinds: `slack`, `msteams`, `mattermost` (a JSON POST to an incoming
webhook, whose URL is the credential and is encrypted at rest), `email` (the
tenant's recipients through the installation's `OCTO_REPORT_SMTP_*` relay) and
`defectdojo` (the bulk Generic Findings Import into *this tenant's* product).

| Variable | Read by | Default | Purpose |
|---|---|---|---|
| `OCTO_NOTIFICATION_CHANNELS_ENABLED` | API | `true` | Register `/api/notification-channels` and announce finished runs. Off means no channels and no sending; unlike webhooks the two cannot be split across replicas, because the send is started by the process that finished the job |
| `OCTO_NOTIFICATION_CHANNEL_MAX_PER_TENANT` | API | `10` | Bound on the destinations one tenant's runs can reach |
| `OCTO_NOTIFICATION_CHANNEL_TIMEOUT_SECONDS` | API | `30` | Per-send budget, for every kind including `email`. Longer than the webhook timeout because a DefectDojo import deduplicates inside the request. The send runs on a background thread, so a channel spending the whole budget delays no request |
| `OCTO_SINGLE_TENANT_ALERTS` | **scanner** | `false` | Declare this installation single-tenant, which is what re-enables the **installation-wide** alert credentials below |

`OCTO_SINGLE_TENANT_ALERTS` is the one row above that the API never reads: the
stages it gates are `scanner/pipeline/alerts.py` and
`scanner/pipeline/defectdojo.py`, which run in the *scanner* process. On the
API host that is the scan subprocess and it inherits the Deployment's
environment; in Kubernetes a scheduled scan is a separate CronJob pod, so the
variable has to be set **there** — it belongs in the `shapoclyack-alerts`
Secret the CronJob already mounts
(`k8s/shapoclyack/examples/api-secrets.example.yaml`), not on the API
Deployment. Set on the API alone it changes nothing at all, silently.

`OCTO_WEBHOOK_ALLOW_PRIVATE_TARGETS` also governs channel URLs: a Slack or
DefectDojo target resolving to a loopback, private or link-local address is
refused under the same SSRF boundary, at creation and again at send time.

#### Migrating off the installation-wide alert variables

Before #351 the scanner's alert stage read `OCTO_SLACK_WEBHOOK`,
`OCTO_TELEGRAM_BOT_TOKEN` / `OCTO_TELEGRAM_CHAT_ID` and `OCTO_SMTP_*`, and the
bulk export read `OCTO_DEFECTDOJO_URL` / `OCTO_DEFECTDOJO_API_KEY`. All of them
are installation-wide, and nothing at that point in the pipeline knew which
tenant the run belonged to — so on a multi-tenant installation every tenant's
scan announced itself in one Slack channel and every tenant's findings were
imported into one DefectDojo product.

They still work, and **only** for an installation that declares itself
single-tenant:

* set `OCTO_SINGLE_TENANT_ALERTS=true` and nothing changes — the config file's
  `alerts:` and `defectdojo:` sections behave exactly as before. This is the
  answer for the standalone scanner CLI, which has no API and no database;
* leave it unset (the default) and both stages skip with
  `skipped_reason: multi_tenant_use_notification_channels` in `alerts.json` /
  `defectdojo.json`, without opening a connection. Nothing is sent to the wrong
  tenant, which is the direction this had to fail in.

To move a multi-tenant installation across, per tenant:

1. `POST /api/notification-channels` with `kind: "slack"` and the incoming
   webhook URL from `OCTO_SLACK_WEBHOOK` as `secret` (a chat webhook URL *is* a
   credential, so it goes in the column that is encrypted, not in `endpoint`);
2. for mail, `kind: "email"` with `config.to` holding what was in
   `OCTO_SMTP_TO`. The relay stays installation-wide — it is infrastructure,
   like Postgres, and was never the part that crossed tenants — so keep
   `OCTO_REPORT_SMTP_HOST` / `OCTO_REPORT_SMTP_FROM` set;
3. for DefectDojo, `kind: "defectdojo"` with `endpoint` = the instance URL,
   `secret` = the API token and `config.product_name` = a product **per
   tenant**. `product_name` is required for exactly that reason;
4. clear the old Secret (`shapoclyack-alerts`, `shapoclyack-defectdojo` in
   `k8s/shapoclyack/examples/api-secrets.example.yaml`) and leave
   `OCTO_SINGLE_TENANT_ALERTS` unset — **but read the next paragraph first if
   any of your scans are CronJob scans**, because for those this step turns
   alerting off and channels do not replace it.

> **Channels only cover runs the API knows about.** The fan-out hangs off job
> completion (`jobs.complete_job` for a sensor upload, `jobs._run_job` for a
> local scan), so it fires for a scan started through `POST /api/jobs`, a
> schedule, or a sensor. A `k8s/shapoclyack/base/local-scan/cronjob.yaml` scan and a
> bare `python -m scanner.main` run create no job row, reach neither function,
> and are therefore **never** announced through a notification channel. For
> those the installation-wide stages are still the only alerting there is:
> keep `shapoclyack-alerts` populated and set `OCTO_SINGLE_TENANT_ALERTS=true`
> on the CronJob — accepting that those alerts are installation-wide — or move
> the schedule into `POST /api/schedules`, where the scan gets a job row, a
> tenant and its tenant's channels. Giving CronJob scans per-tenant channels is
> [#351](https://github.com/onixus/Shapoclyack/issues/351)'s explicit
> non-goal, not an oversight.

Two things this does **not** do. There is no Telegram channel kind: Telegram
was never a per-tenant destination in any installation we know of, and a kind
with no user is a wire format to keep working forever — a tenant that wants it
uses a `webhook` subscription. And a channel send is **not** queued or
retried the way a webhook delivery is: a run summary is only interesting while
it is fresh, so a failure is recorded on the channel (`last_status`, visible in
`GET /api/notification-channels`) and in the job log instead of being replayed.
For the DefectDojo import that is a real limitation — a `503` from the tracker
loses that run's import, and the next scan's import is what recovers it.

### Environment variables by area

The tables below continue the [environment variable reference](#environment-variables)
area by area — workflow events, quotas and the scan queue, logging, rate limits,
audit forwarding, single sign-on and the IdP-authoritative mode, MFA, service
tokens, job leases, the endpoint Agent, advisories, high availability and
retention. Sensor and Agent client certificates have
[their own section](#sensor-and-agent-client-certificates-mtls).

Remediation-workflow events and SLA escalation
([#349](https://github.com/onixus/Shapoclyack/issues/349), see
[vulnerability-lifecycle.md](vulnerability-lifecycle.md#workflow-events-and-sla-escalation)).
The events are opt-in per subscription, so turning these on does not by itself
send anything anywhere:

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_WORKFLOW_EVENTS_ENABLED` | `true` | Emit the eight workflow kinds at all. Off means a subscription naming them simply never matches, and the SLA worker does not start |
| `OCTO_SLA_ESCALATION_ENABLED` | `true` | Run the worker that derives `sla_due_soon`, `sla_breached`, `exception_expiring` and `agent_offline`. Leader-locked, so it is safe to leave on in every replica. Set it to `false` **before** an upgrade if the installation would rather not have its whole existing breach backlog announced by the first tick |
| `OCTO_SLA_ESCALATION_INTERVAL_SECONDS` | `900` | Worker tick (floored at 30). An SLA is measured in days, so a tighter tick buys nothing; a longer one delays a notification rather than losing it, because the marker table decides what has already been said |
| `OCTO_SLA_ESCALATION_MAX_FINDINGS` | `500` | Findings one tenant's tick may announce, oldest deadline first. A tenant that imports a backlog of overdue findings must not turn one tick into that many webhook deliveries. A **window**, not a ceiling: the worker keeps a cursor per tenant and the next tick continues after the last deadline this one reached, so a backlog of 600 findings at the default is drained in two ticks (30 minutes) rather than stopping at 500. The same budget and the same cursor now bound the fleet-wide `agent_offline` sweep, which had neither: a site outage that silenced eight hundred sensors announced all eight hundred in one tick |
| `OCTO_WORKFLOW_MARKER_RETENTION_DAYS` | `365` | Age past which an "already announced" marker is deleted. Deleting one **re-arms its event**, so this is also the period after which a still-breached finding is raised a second time; `0` keeps the markers — and so stops the re-announcement — for tenants without an override of their own (#332; a tenant's window is still applied). Swept by the SLA worker, so it has no switch of its own. A claim taken for a fan-out that then failed is released immediately rather than waiting for this sweep, so a database hiccup delays a notification by one tick |

The owner digest uses the report relay (`OCTO_REPORT_SMTP_*` below): with no
relay configured the digest is skipped with a logged reason and the webhook
events still go out.
Inbound ticket sync — the poller that reads Jira / ServiceNow / DefectDojo
back onto the findings ([#347](https://github.com/onixus/Shapoclyack/issues/347),
see [vulnerability-lifecycle.md](vulnerability-lifecycle.md#inbound-ticket-sync)).
It polls only tickets linked to a finding whose tenant has an enabled
subscription for that transport; the credential and the base URL are that
subscription's:

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_TICKET_SYNC_ENABLED` | `true` | Run the poller in *this* replica. Off keeps the manual `POST /api/vulnerabilities/{id}/ticket/sync` button and the outbound reflection; only the cadence goes away. Leader-locked, so only one replica of those that run it ever polls |
| `OCTO_TICKET_SYNC_POLL_INTERVAL_SECONDS` | `60` | How often the thread wakes to look for due findings. Not the poll cadence — floored at 5 |
| `OCTO_TICKET_SYNC_INTERVAL_SECONDS` | `900` | Default seconds between two reads of the *same* ticket. Overridden per subscription by `transport_config.sync_interval_seconds` (`0` = use this; otherwise ≥ 60). Floored at 60: the poll is one GET per linked finding |
| `OCTO_TICKET_SYNC_BATCH_SIZE` | `200` | Findings polled per subscription per tick, oldest cursor first. The rest stay due for the next tick; raise it if `octo_ticket_sync_lag_seconds` grows while trackers are healthy |
| `OCTO_TICKET_SYNC_RETRY_BASE_SECONDS` | `120` | First hold-off after a *retryable* failure (5xx, timeout); doubles per consecutive failure. The whole subscription is held off, not one ticket — a tracker that is down fails identically for every ticket on it |
| `OCTO_TICKET_SYNC_RETRY_MAX_SECONDS` | `3600` | Hold-off cap |
| `OCTO_TICKET_SYNC_REOPEN_WINDOW_DAYS` | `30` | How long after a `ticket_resolved` closure the tracker may still reopen the finding. Closed findings stay pollable for that path to exist and leave the queue afterwards, or every closure accumulates forever and a year of dead tickets fills the batch ahead of live work. `0` drops the reopen path |

The per-request timeout and the private-target rule are the webhook ones
(`OCTO_WEBHOOK_TIMEOUT_SECONDS`, `OCTO_WEBHOOK_ALLOW_PRIVATE_TARGETS`): it is
the same wire to the same tracker, and giving the poller its own copies would
be two places to change when a self-hosted Jira moves inside the cluster.

Report factory (see
[reports-and-compliance.md](reports-and-compliance.md#configuration)). The
report relay is separate from the scanner's alert SMTP on purpose: an alert
goes to an operations channel and a report goes to a customer.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_REPORTS_ENABLED` | `true` | Register `/api/reports`. Off means no report API at all |
| `OCTO_REPORT_DISPATCH_ENABLED` | `true` | Run the scheduled-report loop in *this* replica; leader-locked, so only one replica ever sends |
| `OCTO_REPORT_DISPATCH_INTERVAL_SECONDS` | `60` | Poll interval for due schedules (floored at 5) |
| `OCTO_REPORT_RETENTION_DAYS` | `365` | Platform default: age past which generated reports and their files are pruned; `0` keeps them for tenants without an override of their own (#332 — a tenant's window is still applied). Swept by the dispatcher, so it has no switch of its own |
| `OCTO_REPORT_SMTP_HOST` | *(empty)* | Relay for emailed reports. Empty means email recipients are recorded as `skipped`, with the reason, rather than silently dropped |
| `OCTO_REPORT_SMTP_PORT` | `25` | Relay port |
| `OCTO_REPORT_SMTP_FROM` | *(empty)* | Envelope sender; required alongside the host |
| `OCTO_REPORT_SMTP_USERNAME` | *(empty)* | Relay username; login is attempted only when set |
| `OCTO_REPORT_SMTP_PASSWORD` | *(empty)* | Relay password |
| `OCTO_REPORT_SMTP_STARTTLS` | `true` | Require an encrypted connection. A relay that refuses fails that recipient rather than sending the report and the relay password in cleartext; set `false` only for a relay that genuinely cannot do TLS |
| `OCTO_REPORT_SMTP_VERIFY_TLS` | `true` | Verify the relay's certificate and hostname during STARTTLS. `smtplib`'s own default verifies neither, so `false` buys encryption against a passive listener and nothing against a relay that is not the one you meant. Prefer trusting the internal CA system-wide; a `prod` process warns while this is off |
| `OCTO_REPORT_SMTP_TIMEOUT_SECONDS` | `20` | Per-message budget |
| `OCTO_REPORT_S3_BUCKETS` | *(empty)* | Buckets a report schedule may deliver to (`s3://bucket/folder`, written under `<tenant>/<folder>/`; [#355](https://github.com/onixus/Shapoclyack/issues/355)); uses the `OCTO_ARTIFACT_S3_*` endpoint and credentials. Empty switches the S3 transport off; the artifact bucket is always refused. Needs `OCTO_ARTIFACT_BACKEND=s3` or explicit `OCTO_ARTIFACT_S3_ACCESS_KEY_ID`/`..._SECRET_ACCESS_KEY` |

Product licensing ([ADR 0007](adr/0007-product-licensing.md)). Installation-wide
access to Lariska, Brand Watch, and the right to start **new** scans for the
contracted product term. Quotas answer "how much"; the license answers
"whether, and until when". Signed files are produced offline with
`tools/license_gen` and uploaded via `POST /api/license`.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_LICENSE_ENFORCEMENT_ENABLED` | `false` | When `true`, a missing, expired or not-yet-valid license blocks new scan starts and gated features. Off keeps existing installs and CI working without a license file; an uploaded license that has expired, or whose signature does not match the pin, still blocks new scans. A store read failure also fails closed |
| `OCTO_LICENSE_PUBLIC_KEY` | *(empty)* | Base64 Ed25519 public key pinning accepted generator signatures. Required to upload a license and to trust an installed one. Empty is only viable while no license row exists and enforcement is off |

Per-tenant usage quotas (ROADMAP Track E, MSSP operations; see
[api-and-rbac.md](api-and-rbac.md#usage-metering-and-quotas)). These are the
platform **defaults**, applied to any tenant that has no `tenant_quotas` row of
its own; a row overrides them in either direction, including back to unlimited.
The shipped default is **unlimited**, and that is a decision, not an oversight:
a quota is a commercial boundary, so it fails open on upgrade, unlike the
approved scan scope, which deliberately fails closed. An installation that
never sold a limit keeps scanning exactly as before.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_QUOTA_DEFAULT_MAX_ASSETS` | `0` | Assets a tenant without its own quota row may hold (`active` or `stale`). `0` means unlimited. Newly discovered assets past the limit are not registered; existing ones keep being updated and the scan still succeeds |
| `OCTO_QUOTA_DEFAULT_MAX_SCANS_PER_MONTH` | `0` | Scans a tenant without its own quota row may start per UTC calendar month. `0` means unlimited. Past the limit `POST /api/jobs` answers `429` with `Retry-After` set to the seconds left in the period |
| `OCTO_QUOTA_ENFORCEMENT_ENABLED` | `true` | Whether a reached limit actually refuses anything. Off, the meter still counts and `/api/usage` still answers — metering-only is the normal first state, because an MSSP wants to watch consumption against the number it sold for a billing period or two before it starts refusing its customer's scans |

A negative value is floored to `0`, i.e. unlimited: this is a billing setting,
and the safe direction for it to fail in is "do not refuse the customer".

Scan queue admission ([#365](https://github.com/onixus/Shapoclyack/issues/365)).
The per-tenant ceilings — `max_concurrent_scans` and `max_queued_scans` — are
set over the API (`PUT /api/tenants/{id}/queue-limits`, see
[api-and-rbac.md](api-and-rbac.md#queue-priority-concurrency-and-admission))
and are unlimited until set; these are the installation-wide knobs around them.
Not gated on `OCTO_QUOTA_ENFORCEMENT_ENABLED`: they protect the executors, not
the invoice.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SCAN_QUEUE_MAX_DEPTH` | `0` | Jobs that may wait in `queued` across every tenant. Past it `POST /api/jobs` answers `429` with `Retry-After` whichever tenant asks, and the recurring dispatcher defers the occurrence by `OCTO_SCAN_QUEUE_RETRY_AFTER_SECONDS` (stat `deferred_queue_full`), up to its next occurrence, after which it is skipped (`skipped_queue_full`). `0` means unlimited. Verification re-scans are exempt |
| `OCTO_SCAN_QUEUE_RETRY_AFTER_SECONDS` | `60` | The `Retry-After` a full-queue `429` carries (floored to `1`). A queue drains at the pace scans finish, which the API cannot predict, so this is a back-off rather than a promise |
| `OCTO_SCAN_QUEUE_LOCAL_POLL_SECONDS` | `5` | How often a local scan held back by its tenant's `max_concurrent_scans` asks again for a slot (floored to `0.5`). Only a tenant with a ceiling ever waits |

Logging ([#330](https://github.com/onixus/Shapoclyack/issues/330)). Read from
the environment rather than from a settings object, because the configuration
has to be in place before `load_settings()` runs — a `prod` start that refuses
on built-in credentials is the one line an operator will read. The same two
variables are honoured by the API and by the sensor (`agent/worker.py`); see
[operations.md](operations.md#logs-and-observability) for the log shape and
what the redaction filter does and does not cover.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_LOG_FORMAT` | `text` | `text` or `json`. `json` emits one object per line (`ts`, `level`, `logger`, `msg`, `request_id`, plus `exc` on a traceback) for a shipper; `text` stays readable in a terminal. The same five fields on both processes — on the sensor `request_id` is always empty, since it serves no requests and correlates by `job_id`, but the field is there so one shipper schema covers both. Both formats timestamp in UTC. An unrecognised value warns on stderr and reads as `text`. The API hands the same formatter to uvicorn, so `uvicorn.access` is in the chosen format too |
| `OCTO_LOG_LEVEL` | `INFO` | Any level name (`DEBUG`, `INFO`, `WARNING`, `ERROR`). An unrecognised name warns and reads as `INFO` rather than silencing the process, and so does `NOTSET` — on the root logger it means "no level check at all". `DEBUG` does not reach `sqlalchemy.engine`/`sqlalchemy.pool` (held at `WARNING`, because the statement log prints bound parameters) or `paramiko`/`httpx`/`httpcore`/`nats` (held at `INFO`); see [operations.md](operations.md#secret-redaction-and-what-it-does-not-cover). On the sensor, `--verbose` still wins over this |

OpenTelemetry (ROADMAP P3). Empty endpoint means no TracerProvider — the
API does not buffer spans nobody will read. Traces are request timing, not
scan observations.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_OTEL_EXPORTER_OTLP_ENDPOINT` | *(empty)* | OTLP HTTP traces URL (`http://collector:4318/v1/traces`). Empty disables tracing |
| `OCTO_OTEL_SERVICE_NAME` | `shapoclyack-api` | `service.name` resource attribute |
| `OCTO_OTEL_TRACES_SAMPLER_RATIO` | `1.0` | Share of **root** spans kept, `0.0`-`1.0` ([#330](https://github.com/onixus/Shapoclyack/issues/330)). Sampling is parent-based: a request arriving with a `traceparent` keeps the decision the ingress or the console already made, so a sampled trace never loses its API span. `1.0` keeps everything, which is right for a demo and expensive for an installation whose console polls run state all day. A value outside the range is clamped, and one that is not a number warns and reads as `1.0` — an observability knob should not be able to stop the API from starting |

Login rate limiting and the auth audit trail (see
[api-and-rbac.md](api-and-rbac.md#login-rate-limiting-and-the-auth-audit-trail)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_LOGIN_RATE_LIMIT_ENABLED` | `true` | Enforce the login limit. Off still records every attempt in `auth_events` — the audit trail is not the limiter |
| `OCTO_LOGIN_RATE_LIMIT_MAX_FAILURES` | `5` | Failed logins allowed per `(username, client IP)` inside the window. A typo budget, not a guessing budget |
| `OCTO_LOGIN_RATE_LIMIT_WINDOW_SECONDS` | `900` | Length of that window. Failures age out of it on their own; nothing unlocks an account by hand |
| `OCTO_LOGIN_RATE_LIMIT_IP_MAX_FAILURES` | `50` | Failures allowed per client IP across *all* usernames, in the same window — what walking a username list looks like. Much looser on purpose: one NAT or office egress address is many legitimate users, and tripping it refuses them too |
| `OCTO_TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy IPs/CIDRs. `X-Forwarded-For` is read **only** when the immediate peer is one of these. Leave empty and every attempt is attributed to the socket peer — set it when the API sits behind an ingress, or the whole installation shares one limiter key |
| `OCTO_AUTH_EVENT_RETENTION_DAYS` | `90` | Age past which `auth_events` rows are pruned; `0` keeps them forever. Rows inside the limiter window are kept regardless, so a short retention cannot weaken the lockout |
| `OCTO_AUDIT_EVENT_RETENTION_DAYS` | `365` | Age past which `audit_events` (the administrative trail, #327) rows are pruned; `0` keeps them forever. The API never prunes them — the rows are append-only and only `python -m api.services.audit_retention`, run with its own credentials, can, see [operations.md](operations.md#audit-trail-immutability-and-retention-327-329) |

General request rate limiting and the request-body cap
([#320](https://github.com/onixus/Shapoclyack/issues/320), see
[api-and-rbac.md](api-and-rbac.md#request-rate-limiting-and-body-size)). Each
bucket holds up to `*_BURST` requests and refills at `*_PER_SECOND`; a request
that finds its bucket empty is answered `429` with `Retry-After`. A
`*_PER_SECOND` of `0` turns that bucket off.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_RATE_LIMIT_ENABLED` | `true` | Charge authenticated requests to the buckets below. Off is the kill switch; the login limiter above is separate and keeps working |
| `OCTO_RATE_LIMIT_PRINCIPAL_PER_SECOND` | `20` | Refill of one console user's or one service token's bucket. A sustained 20/s from one principal is a loop, not a person |
| `OCTO_RATE_LIMIT_PRINCIPAL_BURST` | `300` | Capacity of that bucket: a console page fans out a few dozen reads at once, and a script catching up after a pause has room |
| `OCTO_RATE_LIMIT_TENANT_PER_SECOND` | `100` | Refill of the bucket a tenant's users and service tokens **share**, so one customer's automation cannot take the API from the others. The platform admin is not charged to it |
| `OCTO_RATE_LIMIT_TENANT_BURST` | `2000` | Capacity of the tenant bucket |
| `OCTO_RATE_LIMIT_AGENT_PER_SECOND` | `4` | Refill of one sensor's or endpoint agent's bucket. An idle sensor sends a heartbeat **and** a claim on every pass of its loop, so it makes two requests per `OCTO_AGENT_POLL_INTERVAL`: 0.4/s at the default 5 s, 2/s at the 1 s minimum this default is sized for (a busy sensor heartbeats every 60 s). Lariska heartbeats every 60 s and submits hourly. 4/s is twice the 1 s sensor, so its busy heartbeats and retries still find tokens; a sensor polling faster than once a second needs this raised. Agents are **never** charged to the tenant bucket: a fleet's traffic grows with its size, and a shared bucket sized for people would throttle a large fleet's heartbeats. The results upload is not charged at all — it is one request per claimed job, and refusing it would lose the scan |
| `OCTO_RATE_LIMIT_AGENT_BURST` | `120` | Capacity of that bucket — what a sensor coming back from an outage spends on its backlog of retries |
| `OCTO_RATE_LIMIT_LEGACY_AGENTS_PER_ADDRESS` | `25` | A legacy `OCTO_AGENT_TOKEN` sensor names no agent, so it is charged per **source address** — and one address is often a whole fleet: every sensor behind an ingress when `OCTO_TRUSTED_PROXIES` is unset, every sensor of a site behind its NAT. That bucket is the agent bucket times this (100/s, burst 3000 at the defaults): 25 sensors at a 1 s poll, 125 at 5 s. Counted as `scope="legacy_agent"`. Set `OCTO_TRUSTED_PROXIES` so each site is its own address, raise this for a larger fleet behind one, or move the fleet to provisioning keys, where every sensor has a bucket of its own |
| `OCTO_MAX_BODY_BYTES` | `1048576` (1 MiB) | Request-body cap for every route without a larger cap of its own. Enforced from `Content-Length` before a byte is read, **and** by counting a chunked body as it arrives, so a body without a length is cut off at the same size. The routes that take a target list are under `OCTO_TARGET_LIST_MAX_BODY_BYTES` instead. The routes with their own cap keep it: the inventory submission (`OCTO_ENDPOINT_INVENTORY_MAX_BODY_BYTES`), the results upload (`OCTO_AGENT_RESULTS_MAX_BODY_BYTES`), the wordlist upload (`OCTO_WORDLIST_MAX_BODY_BYTES` plus 64 KiB of multipart envelope), the endpoint-agent build upload (64 MiB plus envelope) and the compliance framework import (six times the 1 MiB definition limit, for a client that escapes non-ASCII). Raising this never lowers those |
| `OCTO_TARGET_LIST_MAX_BODY_BYTES` | `16777216` (16 MiB) | Request-body cap for the routes whose body is a target list or a scope: `POST /api/jobs`, `POST`/`PATCH /api/schedules`, `POST`/`PATCH /api/maintenance-windows`, and `PUT /api/tenants/{tenant_id}/scan-scope`. Nothing limits how many targets these name, and a certificate-transparency export for one large customer is megabytes of domains — 16 MiB is about 500 000 of them. Never lower than `OCTO_MAX_BODY_BYTES` |

The buckets are rows of the `UNLOGGED` table `rate_limit_buckets` (migration
`0069`), so every replica spends from the same one, refilled from the
database's clock rather than a replica's. On the SQLite dev fallback they live
in the process instead: a real limit for that one process, not shared, and full
again after a restart — the same caveat as everything else SQLite cannot share.
If Postgres cannot be reached the limiter **lets requests through** and logs
one warning a minute: turning a database blip into a 429 for every caller would
make the limiter the outage.

Audit trail to a SIEM ([#328](https://github.com/onixus/Shapoclyack/issues/328),
see [operations.md](operations.md#audit-events-to-siem-328)). The API side needs
no configuration of its own: with `OCTO_NATS_URL` set, each committed
`audit_events` row is published to `events.audit.{tenant}` after the commit, and
with it unset **nothing is published**. The variables below are read by the
forwarder worker (`python -m api.services.audit_syslog_forwarder`) only:

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_AUDIT_SYSLOG_URL` | *(empty)* | `tls://host:6514` or `tcp://host:514`. Required — the worker refuses to start without it rather than forwarding nothing quietly. `tcp://` connects and warns on every connect; **UDP is not implemented**, because it carries no delivery signal and so nothing could decide when an event may be acknowledged |
| `OCTO_AUDIT_SYSLOG_SOURCE` | `nats` | `nats` reads `events.audit.>` from JetStream (durable `octo-audit-syslog`); `db` walks `audit_events` by id and keeps its place in `audit_forward_cursors`. `db` exists for installations with no `OCTO_NATS_URL` and has a visibility window `nats` does not — see the table in operations.md |
| `OCTO_AUDIT_SYSLOG_CA` | *(empty)* | PEM bundle verifying the collector. Unset falls back to the system trust store, which is right for a publicly issued certificate. `OCTO_CA_BUNDLE` is not consulted here: the SIEM link is not the outbound-HTTPS trust decision |
| `OCTO_AUDIT_SYSLOG_CERT` / `OCTO_AUDIT_SYSLOG_KEY` | *(empty)* | Client certificate and key, for a collector that requires one |
| `OCTO_AUDIT_SYSLOG_TLS_HOSTNAME` | *(empty)* | Name to verify the collector's certificate against, when it differs from the host in the URL |
| `OCTO_AUDIT_SYSLOG_HOSTNAME` | *(hostname)* | Value of the RFC 5424 `HOSTNAME` field. Set it to the installation's name: the pod name changes on every restart and makes a SIEM's host list unusable |
| `OCTO_AUDIT_SYSLOG_FACILITY` | `13` | Syslog facility. 13 is `log audit`, which is what CEF ingest rules are usually written against |
| `OCTO_AUDIT_SYSLOG_TIMEOUT_SECONDS` | `10` | Connect and write timeout, per write. In `db` mode the whole batch is sent inside the transaction that moves the cursor, so a slow-but-alive receiver can hold that row lock for up to this × `OCTO_AUDIT_SYSLOG_DB_BATCH` — lower the batch, not just the timeout, if that matters |
| `OCTO_AUDIT_SYSLOG_DB_BATCH` | `200` | Rows per `db`-mode poll. Small for the same reason |
| `OCTO_AUDIT_SYSLOG_DB_POLL_SECONDS` | `10` | Idle wait between `db`-mode polls. A full batch goes straight round again |
| `OCTO_AUDIT_SYSLOG_DB_LAG_SECONDS` | `15` | How far behind the present `db` mode reads. `occurred_at` is stamped when the change is recorded but the row appears only at COMMIT, so a shorter lag risks passing a row that had not yet been published; a transaction that outlives this window between the two can still be skipped |

Single sign-on (see [api-and-rbac.md](api-and-rbac.md#single-sign-on-oidc)).
SSO stays **off** until the first three are all set:

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_OIDC_ISSUER` | *(empty)* | Provider issuer URL. Its `.well-known/openid-configuration` supplies every endpoint and signing algorithm, so nothing about the provider is configured twice. Must be `https` (plain `http` only for a loopback dev provider) |
| `OCTO_OIDC_CLIENT_ID` | *(empty)* | This installation's client id at the provider |
| `OCTO_OIDC_CLIENT_SECRET` | *(empty)* | Its client secret. Never logged, never returned by any endpoint |
| `OCTO_OIDC_REDIRECT_URI` | *(derived)* | Where the provider sends the browser back. Empty derives `{OCTO_PUBLIC_BASE_URL}/api/auth/oidc/callback` — never the request's own `Host` header, which the client writes |
| `OCTO_OIDC_SCOPES` | `openid email profile` | Scopes requested from the provider |
| `OCTO_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim holding the console username; falls back to `email`, then `sub` |
| `OCTO_OIDC_JIT_PROVISIONING` | `false` | Create a console account for an identity that has none. **Off by default**: with it on, anyone the identity provider will authenticate gets an account |
| `OCTO_OIDC_DEFAULT_ROLE` | `viewer` | Role for a provisioned account when no claim maps to one. The lowest privileged role on purpose — a higher default grants it to everyone the IdP knows. An unrecognised value falls back to `viewer` with a warning |
| `OCTO_OIDC_ROLE_CLAIM` | *(empty)* | Claim holding the caller's groups, e.g. `groups` |
| `OCTO_OIDC_ROLE_MAP` | *(empty)* | JSON object mapping those values to console roles, e.g. `{"vm-admins":"admin","vm-ops":"operator"}`. The **highest** match wins; an unmapped group grants nothing, and an entry naming an unknown role is dropped rather than downgraded. Malformed JSON is logged and ignored rather than refused at startup: this is parsed on every boot whether or not SSO is configured, so a typo here must not stop the whole API |
| `OCTO_OIDC_TENANT_CLAIM` | *(empty)* | Claim naming the tenant a provisioned account is granted membership in. The grant is `source: local`, so turning `OCTO_IDP_AUTHORITATIVE` on later does not revoke it. Ignored when `OCTO_IDP_AUTHORITATIVE` is on: the group map is then the only source of memberships. Set (like `OCTO_IDP_GROUP_MAP`), it also tells the resync that this installation places accounts in tenants: an account it leaves with no membership is disabled rather than let into `default` |
| `OCTO_IDP_AUTHORITATIVE` | `false` | Make the identity provider authoritative ([api-and-rbac.md](api-and-rbac.md#idp-authoritative-resync), #316): every SSO login recomputes the global role from `OCTO_OIDC_ROLE_MAP` and the IdP-granted memberships from `OCTO_IDP_GROUP_MAP`, removes the ones the groups no longer grant, and disables an account in no mapped group — or in no tenant, where `OCTO_IDP_GROUP_MAP` or `OCTO_OIDC_TENANT_CLAIM` is set and the account is not a platform admin (it would otherwise act in `default`). Memberships granted by a person are never touched; break-glass accounts are skipped. **Map the admin group in `OCTO_OIDC_ROLE_MAP` first** — the global role of every SSO account follows the map from the next login. With both maps empty, or `OCTO_OIDC_ROLE_CLAIM` empty, it stays off and warns at startup, because obeying it would disable every SSO account. A token that does not list the groups (claim missing, or Entra ID's overage) changes nothing at that login and provisions nothing, counted in `octo_idp_resync_skipped_total` — see `OCTO_IDP_GROUPS_CLAIM_REQUIRED` |
| `OCTO_IDP_GROUPS_CLAIM_REQUIRED` | `false` | Declare that the IdP always sends `OCTO_OIDC_ROLE_CLAIM`, even empty. Then a token **without** the claim means "in no group" under `OCTO_IDP_AUTHORITATIVE` (memberships removed, account disabled) instead of "not listed" (login resyncs nothing). Leave it off for an IdP that drops an empty claim (Okta by default), or every such login disables the account. Entra ID's overage pointer (`_claim_names`, `hasgroups`) is "not listed" either way ([api-and-rbac.md](api-and-rbac.md#idp-authoritative-resync)) |
| `OCTO_IDP_GROUP_MAP` | *(empty)* | JSON object mapping IdP groups (values of `OCTO_OIDC_ROLE_CLAIM`, or SCIM group names) to tenant memberships, e.g. `{"acme-ops": [{"tenant_id": "acme", "role": "operator"}], "acme-audit": {"tenant_id": "acme", "role": "auditor"}}`. The role is a built-in tenant role or one the tenant defined. Several groups granting one tenant resolve to the highest-ranked role. An unknown tenant grants nothing (logged where it is applied); a role the tenant does not have grants nothing, and the resync leaves alone only the IdP memberships in that tenant whose role no entry of the map names, logging an error until the map is fixed. A tenant role the map names can be neither renamed nor deleted (`409`): change the map first. Malformed JSON is logged and ignored, like `OCTO_OIDC_ROLE_MAP`. Shared by the SSO resync and SCIM, where a group grants no more than the SCIM token that created it could, nor a member more than the token that added it could. A group mapped only in `OCTO_OIDC_ROLE_MAP` places nobody in a tenant once this is set: map `default` here to keep people there |
| `OCTO_OIDC_DEFAULT_TENANT` | `default` | Tenant used when that claim is missing |
| `OCTO_OIDC_CACHE_TTL_SECONDS` | `3600` | Discovery/JWKS cache lifetime. Rotation is also handled out of band: an unknown `kid` forces one refresh before the token is refused |
| `OCTO_OIDC_STATE_TTL_SECONDS` | `600` | How long one authorization request stays valid — it only has to cover a human typing a password at the provider. It is also the whole bound on the `oidc_pending_states` table: the record is a row shared by every replica (#321), single-use, and swept once it expires. No session affinity is needed, and nothing evicts a *live* pending login the way the old 10,000-per-replica cap did |
| `OCTO_OIDC_HTTP_TIMEOUT_SECONDS` | `10` | Per-request timeout for discovery, JWKS and the token exchange |
| `OCTO_OIDC_POST_LOGIN_REDIRECT` | *(empty)* | Where the callback sends the browser once the session exists, with the token in the URL **fragment** (never a query string, which lands in access logs). Empty makes the callback answer with the same JSON body as password login, which is what an API-only install wants; a console install points this at its `/login` page |

SAML 2.0 and LDAP/AD ([#317](https://github.com/onixus/Shapoclyack/issues/317);
protocol and security details in [api-and-rbac.md](api-and-rbac.md#saml-20-and-ldap--active-directory)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SAML_SP_ENTITY_ID` | *(empty)* | SP entity id. Required to enable SAML |
| `OCTO_SAML_IDP_METADATA_URL` / `OCTO_SAML_IDP_METADATA_PATH` | *(empty)* | IdP metadata URL (HTTPS, no redirects) or local XML file. Exactly one is required |
| `OCTO_SAML_SP_X509_CERT` / `OCTO_SAML_SP_PRIVATE_KEY` | *(empty)* | SP PEM certificate/key for assertion decryption and request/metadata signatures. Store the key in a Secret |
| `OCTO_SAML_ACS_URL` / `OCTO_SAML_SLO_URL` | *(derived)* | Assertion-consumer and single-logout URLs. Empty derives them from `OCTO_PUBLIC_BASE_URL`; request `Host` is never trusted |
| `OCTO_SAML_REQUIRE_ENCRYPTED_ASSERTION` | `true` | Require an encrypted assertion. Signed Responses are required independently and cannot be disabled |
| `OCTO_SAML_SIGN_REQUESTS` | `true` | Sign AuthnRequest and SLO messages and SP metadata |
| `OCTO_SAML_USERNAME_ATTRIBUTE` | *(NameID)* | Attribute used as console username |
| `OCTO_SAML_EMAIL_ATTRIBUTE` / `OCTO_SAML_GROUPS_ATTRIBUTE` / `OCTO_SAML_TENANT_ATTRIBUTE` | `email` / `groups` / *(empty)* | Attribute mapping. Groups use the shared `OCTO_OIDC_ROLE_MAP` and `OCTO_IDP_GROUP_MAP` |
| `OCTO_SAML_EMAIL_VERIFIED` | `false` | Whether the IdP verifies the email attribute for existing-account linking. Both sides must still carry a verified address |
| `OCTO_SAML_JIT_PROVISIONING` / `OCTO_SAML_DEFAULT_ROLE` / `OCTO_SAML_DEFAULT_TENANT` | `false` / `viewer` / `default` | Account provisioning and fallback authorization |
| `OCTO_SAML_STATE_TTL_SECONDS` | `600` | Lifetime of single-use AuthnRequest/SLO state shared by all replicas |
| `OCTO_SAML_METADATA_CACHE_TTL_SECONDS` / `OCTO_SAML_HTTP_TIMEOUT_SECONDS` | `3600` / `10` | Remote metadata cache and fetch timeout |
| `OCTO_LDAP_URL` / `OCTO_LDAP_BASE_DN` | *(empty)* | Directory URL and search base. Required to enable LDAP. Use `ldaps://` or StartTLS |
| `OCTO_LDAP_BIND_DN` / `OCTO_LDAP_BIND_PASSWORD` | *(empty)* | Optional service account for user/group search; configure both or neither |
| `OCTO_LDAP_USER_DN_TEMPLATE` | *(empty)* | Optional direct-bind template such as `uid={username},ou=people,dc=example,dc=com`; values are DN-escaped |
| `OCTO_LDAP_USER_FILTER` | `(sAMAccountName={username})` | User search filter; the username is filter-escaped |
| `OCTO_LDAP_GROUP_SEARCH_BASE` / `OCTO_LDAP_GROUP_FILTER` / `OCTO_LDAP_GROUP_ATTRIBUTE` | base DN / `(member={user_dn})` / `cn` | Group search and values used by the shared role/membership maps |
| `OCTO_LDAP_USERNAME_ATTRIBUTE` / `OCTO_LDAP_EMAIL_ATTRIBUTE` / `OCTO_LDAP_TENANT_ATTRIBUTE` | `sAMAccountName` / `mail` / *(empty)* | User attribute mapping |
| `OCTO_LDAP_EMAIL_VERIFIED` | `false` | Whether directory mail is verified for existing-account linking |
| `OCTO_LDAP_JIT_PROVISIONING` / `OCTO_LDAP_DEFAULT_ROLE` / `OCTO_LDAP_DEFAULT_TENANT` | `false` / `viewer` / `default` | Account provisioning and fallback authorization |
| `OCTO_LDAP_START_TLS` / `OCTO_LDAP_VERIFY_TLS` / `OCTO_LDAP_CA_FILE` | `false` / `true` / *(system trust)* | Transport protection. Prod refuses plain LDAP without StartTLS and unverified TLS |
| `OCTO_LDAP_CONNECT_TIMEOUT_SECONDS` | `5` | Connect and receive timeout |

Multi-factor authentication and local-login policy (see
[api-and-rbac.md](api-and-rbac.md#multi-factor-authentication),
[#315](https://github.com/onixus/Shapoclyack/issues/315)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_MFA_REQUIRED_ROLES` | *(empty)* | Comma-separated console roles that must carry a second factor, e.g. `admin`. Matches the account's **global** role only, as before. Since #504 naming `admin` also switches on the derived `OCTO_MFA_REQUIRED_PERMISSIONS` below, which is what covers a tenant's admin or approver whose global role is `viewer`. Empty — the default — means enrolment is available to everyone and required of nobody, which is why an upgrade changes nothing. An account covered by the policy that has not enrolled still signs in, but its session carries `mfa_pending` and reaches only the MFA setup routes, `/api/auth/me` and the two ways out. An unknown role is dropped with a warning rather than refusing startup: dropping one only relaxes the requirement, where raising would take the API down over a typo |
| `OCTO_MFA_REQUIRED_PERMISSIONS` | *(derived)* | Comma-separated permission keys ([catalogue](api-and-rbac.md#permissions)); an account holding any of them in **at least one** tenant — through a built-in role, a tenant-defined role, or the global `admin` — must carry a second factor (#504). **Unset** derives it: `tenant.member.manage,tenant.credential.manage,scan_scope.approve,vulnerability.exception.approve,endpoint_agent.manage` when `OCTO_MFA_REQUIRED_ROLES` names `admin`, empty otherwise — and, derived, it also covers any tenant role at the admin rank (3) whatever it lists. `none` turns the permission policy off. Re-evaluated per request, so a grant confines an already-open session on its next call ([api-and-rbac.md](api-and-rbac.md#coverage-by-authority-in-a-tenant-504)). Unknown keys are dropped with a warning; a value made **only** of unknown keys refuses to start, since dropping them all would read as `none` |
| `OCTO_MFA_STEPUP_MINUTES` | `15` | How recently the second factor must have been proved to mint or revoke a service token or a provisioning key, to replace a tenant's scan scope, to grant, change or revoke a tenant membership or write a tenant role, to set the endpoint agent policy or upload/remove its builds, to approve, reject or revoke a risk acceptance, to disable, delete or sign out an account (#504), or to create an account / set a password / change a role / reset somebody's MFA — the full list is in [api-and-rbac.md](api-and-rbac.md#step-up). Applies **only** to accounts that have MFA enabled. Values below `1` are clamped to `1`: zero would demand a code per click, which teaches people to keep an authenticator open beside the console |
| `OCTO_MFA_PHISHING_RESISTANT_ROLES` | *(empty)* | Comma-separated console roles whose sessions count as fully signed in only when the second factor was a **security key or passkey** (WebAuthn), not a TOTP or recovery code. Implies `OCTO_MFA_REQUIRED_ROLES` for those roles. A session of a listed role proved with a code is confined to the MFA routes — where it can register a key and verify with it — rather than refused; its step-ups must be a key as well. Same parsing as `OCTO_MFA_REQUIRED_ROLES`. In `prod`, refuses startup when no WebAuthn relying party can be derived ([api-and-rbac.md](api-and-rbac.md#requiring-a-phishing-resistant-factor)) |
| `OCTO_MFA_PHISHING_RESISTANT_PERMISSIONS` | *(derived)* | The phishing-resistant counterpart of `OCTO_MFA_REQUIRED_PERMISSIONS` (#504): holders of a listed permission in any tenant must sign in, and step up, with a security key. Unset derives the tenant-authority set (and the admin-rank rule) when `OCTO_MFA_PHISHING_RESISTANT_ROLES` names `admin`; `none` turns it off; only unknown keys refuses to start. Implies `OCTO_MFA_REQUIRED_PERMISSIONS` for the same accounts. An explicit non-empty list is subject to the same `prod` relying-party check |
| `OCTO_MFA_STEPUP_PHISHING_RESISTANT` | `false` | When `true`, every step-up (credentials, account administration, removing a key) must be proved with a security key, for every account that has MFA enabled — an account holding only an authenticator app cannot perform those operations until it registers a key. Same `prod` startup check as above |
| `OCTO_WEBAUTHN_RP_ID` | *(hostname of `OCTO_PUBLIC_BASE_URL`)* | The WebAuthn relying-party ID: the domain keys are scoped to, e.g. `shapoclyack.example.com`. It must equal, or be a registrable suffix of, the host the console is served from. Changing it later orphans every registered key — they are bound to the old ID by the authenticator itself |
| `OCTO_WEBAUTHN_ORIGINS` | *(origin of `OCTO_PUBLIC_BASE_URL`)* | Comma-separated exact origins (`scheme://host[:port]`) a ceremony may come from — the **console's** origin(s), which is not necessarily the API's when they are served separately. An assertion signed on any other origin is refused; this is the check that makes a key phishing-resistant. Never taken from the request. Lower-cased on read, as browsers serialise origins. In `prod` each must be `https` (`localhost` excepted) and have `OCTO_WEBAUTHN_RP_ID` as its host or a parent of it, and the RP ID must not be an IP address — checked whenever WebAuthn is configured or a policy uses it |
| `OCTO_WEBAUTHN_RP_NAME` | `Shapoclyack` | The name the browser shows in its security-key prompt |
| `OCTO_LOCAL_LOGIN` | `enabled` | What password login is for once SSO is configured: `enabled` (the pre-#315 behaviour), `break-glass` (only the accounts below), `disabled` (SSO only). **Ignored entirely when no OIDC, SAML or LDAP provider is set** — an installation with neither is one nobody can reach. An unrecognised value keeps password login *enabled* with a warning, deliberately the opposite of the other unknown-value readers: closing this one locks every operator out of an installation whose SSO may be the broken part |
| `OCTO_BREAK_GLASS_USERS` | *(empty)* | Comma-separated usernames allowed to present a password under `break-glass`. Names, not roles: the point of a break-glass account is that it is specific and closely watched, not a property somebody acquires by promotion. `break-glass` with an empty list behaves as `disabled` and warns at startup in `prod` |

Service tokens (see [api-and-rbac.md](api-and-rbac.md#service-tokens)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SERVICE_TOKENS_ENABLED` | `true` | Register the admin routes. Gates the routes only — an already-issued token keeps authenticating until it is revoked, which is what the revoke endpoint is for |
| `OCTO_SERVICE_TOKEN_DEFAULT_TTL_DAYS` | `90` | Lifetime for a token whose creator named none |
| `OCTO_SERVICE_TOKEN_MAX_TTL_DAYS` | `365` | Ceiling on a requested lifetime. A credential with no expiry is one nobody rotates |
| `OCTO_SERVICE_TOKEN_LAST_USED_INTERVAL_SECONDS` | `300` | How often `last_used_at` may be rewritten. Without it a busy integration turns every request into a write to the hottest row in the table |

Job leases and the reaper (see [architecture.md](architecture.md#leases-and-orphan-recovery)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_JOB_LEASE_SECONDS` | `300` | How long a claimed/running job survives without its executor renewing. Keep it well above the sensor heartbeat interval (60s) — too low and live scans are requeued under a working sensor |
| `OCTO_JOB_INGEST_LEASE_SECONDS` | `900` | How long the lease is held open while a *result* is ingested. The scan is over, but the archive still has to be transferred and extracted and its artifacts written, and a lease lapsing in that window has the reaper hand the job to a second attempt while the first one's result is being processed. Longer than `OCTO_JOB_LEASE_SECONDS` because it covers a transfer over a branch office's uplink plus the ingest itself. A result from a replaced attempt is refused at the final write either way — this is what keeps that refusal rare rather than routine |
| `OCTO_JOB_MAX_ATTEMPTS` | `3` | Hand-outs a job gets before an expired lease fails it instead of requeueing it |
| `OCTO_JOB_CANCEL_GRACE_SECONDS` | `300` | How long a scan an operator stopped may sit in `cancelling` before the reaper finishes it as `cancelled` without the sensor's confirmation ([#360](https://github.com/onixus/Shapoclyack/issues/360)). A cooperating sensor answers on its next heartbeat, so this is the bound on a sensor too old to understand the request, or one that died with the signal in flight. **It is not the only clock on a stop.** A job whose *result* is being ingested is passed over while its ingest lease is open, so a stop pressed during an upload waits out `OCTO_JOB_INGEST_LEASE_SECONDS` (900s) rather than this — deliberately, since dropping a live upload at 300s would refuse it at the fence and take the partial archive with it. Pressing stop a second time past that lease drops a marker a dead replica left behind; see [troubleshooting.md](troubleshooting.md). **Floored at `OCTO_AGENT_STALE_SECONDS` + `OCTO_JOB_REAPER_INTERVAL_SECONDS` (180s by default), not at a constant**: the stop only reaches the sensor on a heartbeat and the reaper only looks once a tick, so a shorter value cannot be answered at all — every cancellation would be recorded as unconfirmed, alerting on each click, and the sensor's honest confirmation would arrive at a job already finished |
| `OCTO_BULK_ACTION_BUDGET_SECONDS` | `45` | How long `POST /api/{vulnerabilities,assets}/bulk` may spend applying ids before it stops and answers with a partial report ([#346](https://github.com/onixus/Shapoclyack/issues/346)). Each id is its own transaction and, for a finding with a tracker key, its own outbound call, so a batch against a slow Jira outruns the proxy in front of the API — and a `504` there leaves work half applied with no statement of which half. Past the budget the ids the batch never reached come back with outcome `deadline` and the caller sends them again. Keep it **below** the read timeout of that proxy (nginx defaults to 60s); `0` turns the budget off |
| `OCTO_JOB_REAPER_ENABLED` | `true` | Run the expiry sweep in this replica. Safe in all replicas; disabling it everywhere means abandoned jobs stay in flight forever |
| `OCTO_JOB_REAPER_INTERVAL_SECONDS` | `60` | Sweep interval |
| `OCTO_RUN_PUBLICATION_MAX_ATTEMPTS` | `5` | How many times an accepted run's publication — object store, run directory, `latest_run.json`, `ingest.results.{tenant}` — is retried before the `run_publications` row stays `dead` for an operator. It also sets the second bound, at twice this many *claims* without one of them reaching an outcome: an attempt is counted where the store refuses, so a publication that kills the replica running it (a tree past the pod's memory limit) records nothing at all and would otherwise be retried forever in silence. The upload is already accepted and the extracted run is on the accepting replica's disk, so this is not a bound on losing data: it is the point at which a store or broker that has been refusing for minutes becomes somebody's decision instead of a timer's. A `dead` row turns `/api/health` degraded (advisory — `/readyz` is unaffected), raises `octo_run_publication_backlog{status="dead"}` and puts a note on the job's `error` |
| `OCTO_RUN_PUBLICATION_RETRY_BASE_SECONDS` | `15` | First backoff after a failed publication; doubles per attempt |
| `OCTO_RUN_PUBLICATION_RETRY_MAX_SECONDS` | `900` | Ceiling for that backoff |
| `OCTO_RUN_PUBLICATION_WORKER_ENABLED` | `true` | Run the publication reconciler in this replica. Safe in all replicas: rows are claimed with `FOR UPDATE SKIP LOCKED` — by a tick and by the accepting request alike — and a running publication renews its hold as it works, so the two do not publish one row at once however long the work takes. Disabling it everywhere means a publication a request could not finish is never finished; disabling it *somewhere* means those replicas never adopt a peer's row, which is worth knowing when a row reaches the orphan deadline (see [operations.md](operations.md)) |
| `OCTO_RUN_PUBLICATION_INTERVAL_SECONDS` | `30` | Reconciler tick |
| `OCTO_RUN_PUBLICATION_ORPHAN_DEADLINE_SECONDS` | `3600` | How long a publication whose extracted tree no replica can reach may go **untouched** before it is declared `dead`. Untouched, not old: the clock runs from the last time some replica was demonstrably working on the row — a publication in flight renews it every few seconds, and a recorded failure writes it — so a replica that is alive and retrying a slow store keeps its own rows however long the upload has been owed. The paths in the row are on the disk of the replica that accepted the upload; a peer that cannot see them gives the row back rather than condemning a run that is merely on somebody else's volume, and with the artifact cache on an `emptyDir` (the HA overlay's default) *no* peer ever can — a row left by a pod the autoscaler removed would otherwise be handed around forever while the job says `succeeded` with nothing behind it. Floored at two adoption windows (`10 × OCTO_RUN_PUBLICATION_INTERVAL_SECONDS`, at least 300s each) so it cannot land before adoption has been tried. Raise it only where the cache is a shared RWX volume and a pod really can come back for its own row |

Recurring-scan dispatcher (see
[architecture.md](architecture.md#schedule-dispatcher-leadership)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SCHEDULER_DISPATCH_ENABLED` | `true` | Start the dispatcher thread in this replica. Safe to leave on everywhere: only the replica holding the advisory lock dispatches. Disabling it in *every* replica stops recurring scans entirely |

Endpoint inventory — snapshots submitted by the Agent (Lariska, the endpoint
inventory agent; `agent_kind = endpoint`):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_ENDPOINT_INVENTORY_ENABLED` | `true` | Register the `/api/endpoint` router at all |
| `OCTO_ENDPOINT_INVENTORY_MAX_BODY_BYTES` | `15728640` | Hard request-body cap, checked from `Content-Length` before JSON parsing |
| `OCTO_ENDPOINT_NATS_EVENTS_ENABLED` | `true` | Publish an `endpoint_inventory_accepted` event to `ingest.endpoint_inventory.{tenant_id}` when a snapshot is accepted (Track D S8). Fail-soft; a no-op without `OCTO_NATS_URL` |
| `OCTO_ENDPOINT_INVENTORY_MAX_SOFTWARE_ITEMS` | `5000` | Software entries per snapshot |
| `OCTO_ENDPOINT_INVENTORY_MAX_IDENTIFIERS` | `16` | Hashed platform identifiers per snapshot |
| `OCTO_ENDPOINT_INVENTORY_MAX_LABELS` | `32` | Labels per snapshot |
| `OCTO_ENDPOINT_INVENTORY_MAX_STRING_LENGTH` | `512` | Per-field string bound |
| `OCTO_ENDPOINT_INVENTORY_MAX_SNAPSHOT_AGE_SECONDS` | `86400` | Reject snapshots collected longer ago than this |
| `OCTO_ENDPOINT_INVENTORY_MAX_FUTURE_SKEW_SECONDS` | `300` | Tolerated clock skew on `collected_at` |
| `OCTO_ENDPOINT_INVENTORY_RATE_LIMIT_PER_HOUR` | `12` | Accepted submissions per Agent per hour |
| `OCTO_ENDPOINT_STALE_HOURS` | `48` | Age after which a device reports `status: "stale"` |
| `OCTO_ENDPOINT_RETENTION_ENABLED` | `true` | Run the in-process retention sweep (both categories below, every tenant) |
| `OCTO_ENDPOINT_INVENTORY_SNAPSHOT_RETENTION_DAYS` | `90` | Platform default: age after which a snapshot's software rows are pruned. `0` keeps them for tenants without an override of their own; before #332 it deleted every superseded list |
| `OCTO_ENDPOINT_INVENTORY_CHANGE_RETENTION_DAYS` | `365` | Platform default: age after which software change events are deleted. `0` keeps them for tenants without an override of their own; before #332 it deleted all of them |
| `OCTO_ENDPOINT_RETENTION_INTERVAL_SECONDS` | `21600` | Sweep interval |
| `OCTO_ENDPOINT_RETENTION_BATCH_SIZE` | `5000` | Rows deleted per statement |

Software→CVE findings in the vulnerability lifecycle (Track E, M3 — see
[software-cve-matching.md](software-cve-matching.md#lifecycle-tracked-findings)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SOFTWARE_MATCH_ENABLED` | `true` | Run the in-process worker that re-matches endpoints whose latest snapshot moved and folds the result into `vulnerabilities`. Leader-locked, so it is safe to leave on in every replica. Off means software findings only move when somebody calls the refresh route |
| `OCTO_SOFTWARE_MATCH_INTERVAL_SECONDS` | `900` | Worker tick. A ceiling on how stale a tracked software finding can be, not a scan cadence — an accepted submission wakes the worker early. It is a real ceiling only while a tick can drain the queue; when it cannot, the log says so and the budget below is what to raise |
| `OCTO_SOFTWARE_MATCH_BATCH_SIZE` | `100` | Devices per batch — per `SELECT`, per matcher run and per fold transaction. A tick takes as many batches as its budget allows, so this is a memory and statement-size knob, not the amount of work a tick does |
| `OCTO_SOFTWARE_MATCH_TICK_BUDGET_SECONDS` | `60` | How long one tick may spend draining, shared across tenants. Whatever is left is still due and is taken by the next tick. Raise it on a large estate; a tick that repeatedly logs `out of tick budget` is the signal |
| `OCTO_SOFTWARE_FINDING_MIN_SEVERITY` | *(unset)* | Severity floor for creating a tracked finding: `critical`, `high`, `medium` or `low`. Unset means no floor. Applies **on top of** the built-in rule that only a match with a published fix becomes a finding at all — raise it when the SLA dashboard is drowning in low-severity backports. Raising it does **not** close the findings that fall below the new floor: they stay open and stop being re-tracked, because a change to this variable is not a remediation anybody performed |

Retro CVE matching — stored service fingerprints re-matched against the NVD
CPE-range dataset (see [retro-cve-matching.md](retro-cve-matching.md)):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_RETRO_MATCH_ENABLED` | `true` | Run the in-process worker. Leader-locked, safe in every replica. Off means nothing is matched — the fingerprints are still recorded, and a later start picks them all up |
| `OCTO_RETRO_MATCH_INTERVAL_SECONDS` | `900` | Worker tick (minimum 10). A ceiling on how long a new dataset or a new fingerprint waits; a recorded run and `POST /api/retro-match/refresh` wake the worker early |
| `OCTO_RETRO_MATCH_BATCH_SIZE` | `200` | Listeners per batch — a statement-size knob, not the work per tick |
| `OCTO_RETRO_MATCH_TICK_BUDGET_SECONDS` | `60` | How long one tick may drain, shared across tenants. The first tick after a full NVD dataset lands re-matches the whole estate; raise this if the log keeps saying `out of tick budget` |
| `OCTO_RETRO_MATCH_MAX_EVENTS` | `50` | Individual `new_cve` events per tenant **per dataset version**; once spent, each tick's new retro findings are announced as one aggregate event (`data.aggregate: true`). `0` sends only aggregates. Findings are created regardless |
| `OCTO_RETRO_MATCH_MAX_AGE_DAYS` | `90` | Listeners not observed for longer than this are not matched (a closed port must not page months later). `0` disables the cut-off |

Artifact storage ([#336](https://github.com/onixus/Shapoclyack/issues/336)):

Scan artifacts — run directories, screenshots, generated reports, the input
files a job hands its executor — go either on the filesystem this process can
see, or in object storage. (Materialised wordlists do not: they are a scratch
copy of a row the database already holds, read by a subprocess on the pod that
wrote them.) The filesystem is the
default and behaves exactly as every release before this one did. Object
storage is what lets the API run more than one replica: artifacts on a
ReadWriteOnce volume pin every pod that mounts it to one node
([high-availability.md](high-availability.md)).

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_ARTIFACT_BACKEND` | `local` | `local` (the filesystem under `OCTO_OUTPUT_DIR` / `OCTO_STATE_DIR`) or `s3`. Anything else **refuses startup** — an operator who asked for object storage and silently got a filesystem would find out when the second replica could not see the first one's runs |
| `OCTO_ARTIFACT_S3_BUCKET` | *(unset)* | Bucket for artifacts. **Required** when the backend is `s3`; refuses startup in `prod` without it |
| `OCTO_ARTIFACT_S3_PREFIX` | *(unset)* | Key prefix inside the bucket, so one bucket can hold several installations. Per-**tenant** prefixes are below it, in the key (`runs/_tenants/<tenant>/<run_id>`, [#427](https://github.com/onixus/Shapoclyack/issues/427)); this one is per installation |
| `OCTO_ARTIFACT_S3_ENDPOINT_URL` | *(unset)* | Empty means AWS. MinIO, Ceph RGW and every other gateway are named here — the same variable shape as the Postgres backup CronJob's `S3_ENDPOINT_URL` |
| `OCTO_ARTIFACT_S3_REGION` | *(unset)* | Passed to boto3 as `region_name` |
| `OCTO_ARTIFACT_S3_ACCESS_KEY_ID` / `OCTO_ARTIFACT_S3_SECRET_ACCESS_KEY` | *(unset)* | Static credentials. Leave both unset on a cluster with an instance role or IRSA — boto3's own credential chain is the preferred shape, and a Secret that does not exist cannot leak |
| `OCTO_ARTIFACT_S3_SESSION_TOKEN` | *(unset)* | For temporary credentials; only read when the two above are set |
| `OCTO_ARTIFACT_S3_ADDRESSING_STYLE` | `auto` | `path` for most self-hosted gateways, `virtual` for AWS, `auto` to leave the choice to boto3 |
| `OCTO_ARTIFACT_S3_VERIFY_TLS` | `true` | `false` skips certificate verification against the gateway. A deliberate downgrade for a lab MinIO with a self-signed certificate; prefer adding the CA |
| `OCTO_ARTIFACT_PRESIGN_ENABLED` | `false` | Answer a download with a redirect to a short-lived signed URL instead of streaming the bytes through the API. Faster, and keeps large artifacts off the API's event loop — but it does not work until you have done something else, which is why it is off. The console downloads through XHR, so the redirect is a cross-origin request the browser blocks unless the **bucket sends CORS headers** for the console's origin; and an in-cluster MinIO is usually not reachable from a browser at all. Turn it on once the bucket's CORS configuration allows `GET` from the console origin |
| `OCTO_ARTIFACT_PRESIGN_EXPIRES_SECONDS` | `900` | How long a signed URL lasts. It is a bearer token for one artifact, valid without a session, so this is clamped to 30 seconds .. 1 day |
| `OCTO_ARTIFACT_CACHE_DIR` | `$OCTO_STATE_DIR/cache/runs` | Node-local working copies of run directories, on a remote backend. A cache and nothing else: losing it costs a re-fetch, never an artifact, so an `emptyDir` is the right volume |
| `OCTO_ARTIFACT_CACHE_TTL_SECONDS` | `60` | How long a working copy is served without re-checking the store. Also how long a replica can disagree with it — a run published elsewhere appears in this pod's copy within the window. `0` re-checks every time |
| `OCTO_ARTIFACT_CACHE_MAX_MB` | `2048` | Budget for the working-copy cache; the oldest copies are evicted past it, never the one being fetched. `0` disables eviction, which on an `emptyDir` means the pod eventually fills its node |

Moving an existing installation into a bucket: `scripts/migrate-artifacts.py`
copies what is on the volume under the same keys new artifacts get. It deletes
nothing, skips what is already there, and is safe to re-run.

Screenshot artifact retention (capture is opt-in via the isolated worker; pixels still expire):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_SCREENSHOT_RETENTION_ENABLED` | `true` | Run the in-process PNG reaper. Safe in every replica; deletes are idempotent |
| `OCTO_SCREENSHOT_RETENTION_DAYS` | `14` | Age after which `runs/*/screenshots/*.png` is deleted, from the artifact store. Platform default: `0` keeps them for tenants without an override of their own (#332; a tenant's window is still applied — `OCTO_SCREENSHOT_RETENTION_ENABLED=false` is the switch). `screenshots.json` is never deleted by this worker |
| `OCTO_SCREENSHOT_RETENTION_INTERVAL_SECONDS` | `3600` | Sweep interval (floored at 60) |

Scan run artifact retention (ROADMAP #187):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_RUN_RETENTION_ENABLED` | `true` | Run the in-process scan artifact reaper. Safe in every replica; directory removals are idempotent |
| `OCTO_RUN_RETENTION_DAYS` | `30` | Age after which a run is deleted — from the artifact store, so the same setting bounds a volume and a bucket. Platform default: `0` keeps runs for tenants without an override of their own (#332; a tenant's window is still applied — `OCTO_RUN_RETENTION_ENABLED=false` is the switch). Do **not** add a bucket lifecycle rule as well: it would expire runs the console still lists |
| `OCTO_RUN_RETENTION_INTERVAL_SECONDS` | `3600` | Sweep interval (floored at 60) |

Risk snapshot retention (#229):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_RISK_SNAPSHOT_RETENTION_ENABLED` | `true` | Run the in-process `risk_score_snapshots` sweep. Safe in every replica; the delete is a range delete |
| `OCTO_RISK_SNAPSHOT_RETENTION_DAYS` | `90` | Platform default: age after which risk snapshots are deleted. `0` keeps them for tenants without an override of their own (#332; a tenant's window is still applied — `OCTO_RISK_SNAPSHOT_RETENTION_ENABLED=false` is the switch). Keep at or above the window the trend chart requests |
| `OCTO_RISK_SNAPSHOT_RETENTION_INTERVAL_SECONDS` | `21600` | Sweep interval (floored at 60) |

Per-tenant retention (#332). Every `OCTO_*_RETENTION_DAYS` above is the
platform *default*; a tenant admin may override each category within bounds,
and a platform admin may place a tenant on legal hold. See
[data-retention.md](data-retention.md):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_RETENTION_BOUNDS` | empty (compiled bounds) | JSON object `{"category": {"min": days, "max": days}}` merged over the per-category bounds in [data-retention.md](data-retention.md#11-data-deleted-on-a-retention-window) — e.g. `{"audit_events": {"min": 1095}}` for a three-year audit floor. Bounds constrain tenant overrides only, never the inherited default. A bound changed after a tenant saved an override binds it from the next sweep: the stored value is clamped into the new bounds and flagged `out_of_bounds`. Give the audit retention CronJob the same value. A malformed value, an unknown category, a `min` below 1 or a `max` above 3650 refuses to start |

Tenant suspension and deletion (#325). See
[tenant-lifecycle.md](tenant-lifecycle.md):

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_TENANT_DELETION_GRACE_DAYS` | `7` | Days between a deletion request and the earliest moment its purge may be approved. The tenant is suspended for the whole period and the request can be cancelled with nothing lost. `0` allows approving at once |
| `OCTO_TENANT_DELETION_TWO_PERSON` | `true` | The platform admin who approves a purge must not be the one who requested the deletion. Only `false`, `0`, `no` or `off` turn it off — anything else, a typo included, keeps it on. Turn off only on an installation with a single platform admin |
| `OCTO_TENANT_PURGE_ENABLED` | `true` | Run the purge worker. Safe in every replica: a deletion is claimed with `FOR UPDATE SKIP LOCKED` and held on a lease renewed between batches |
| `OCTO_TENANT_PURGE_INTERVAL_SECONDS` | `30` | How often the worker looks for an approved deletion (floored at 5) |
| `OCTO_TENANT_PURGE_BATCH_SIZE` | `1000` | Rows per `DELETE` in the Postgres steps. Every batch re-checks the legal hold under the tenant row lock |
| `OCTO_TENANT_PURGE_UNUSED_STORES` | empty | Comma-separated stores this installation does not run: `clickhouse`, `jetstream`. The purge skips a store only when it is named here; a store not configured on the replica running the step (`OCTO_CLICKHOUSE_URL`/`OCTO_NATS_URL` unset) and not named here **fails** the step, so a replica with drifted configuration cannot record another replica's data as absent, and the approval of a purge is refused (409) on a replica where it would fail that way. An unknown name refuses to start. Set it before deleting a tenant on an installation without ClickHouse or NATS; the k8s base declares both (`clickhouse,jetstream`) and each patch that sets a URL takes its store off (docs/tenant-lifecycle.md §8) |


Never commit real URLs containing credentials. Supply them through the platform
secret mechanism.

## Validate before a run

```bash
python -m scanner.main \
  --config scanner/config/default.yaml \
  --validate-config
```

Also render deployment configuration before applying it:

```bash
kubectl kustomize k8s/shapoclyack/overlays/dev >/dev/null
```

## Serving the API over TLS

The API terminates TLS itself when `OCTO_API_TLS_CERT` and `OCTO_API_TLS_KEY`
both point at a PEM certificate and its key. An ingress in front of it is still
the right answer for a cluster that has one; this is for the installations that
do not — a lab stand, a single node, an appliance — and for the case where a
client refuses to talk to plaintext at all.

**Both or neither.** Setting one without the other refuses to start, and so
does a path that does not exist. A listener that was meant to be encrypted and
silently is not is worse than one that does not come up, because every client
that trusted it would have been right to refuse and would not know to.

```
OCTO_API_TLS_CERT=/etc/shapoclyack/tls/tls.crt
OCTO_API_TLS_KEY=/etc/shapoclyack/tls/tls.key
```

Kubernetes probes must move to `scheme: HTTPS` with it, or they speak plaintext
to a TLS listener and the pod never becomes ready. `kubelet` does not verify
the certificate for an `httpGet` probe, so a self-signed one is fine there.

### The kind stand

`scripts/dev-up.sh` calls `scripts/dev-tls-cert.sh`, which issues a
development CA and a server certificate and puts them in the cluster as the
`shapoclyack-api-tls` Secret. The stand then answers **https** on the same port
as before — 8080 — because changing the port would mean editing
`k8s/kind-config.yaml`, and that means recreating the cluster and discarding
the Postgres volume with the inventory in it.

The certificate covers `127.0.0.1`, `localhost`, the in-cluster service names
and **the machine's LAN address**. That last one is the point: a sensor or an
Agent on another machine connects by IP, and a certificate without it verifies perfectly
from the host that issued it and fails everywhere else — the shape of bug that
is found last. It is reissued when the address changes or the certificate is
within a week of expiry, and left alone otherwise, so a rebuild does not hand
every sensor and Agent a new trust anchor.

Hand `.dev-tls/ca.crt` to whatever connects:

```bash
curl --cacert .dev-tls/ca.crt https://127.0.0.1:8080/api/health
```

An Agent (Lariska) takes it as `tls_ca_file` (`/ca <path>` for
`install-lariska.cmd`). This is what a remotely offered Agent upgrade needs:
without TLS the Agent refuses it, because the build and the sha256 that vouches
for it travel on the same connection and whoever can rewrite one can rewrite
both.

`.dev-tls/` is git-ignored. It holds a private key and a CA whose only purpose
is to be trusted by lab agents; nothing in it belongs in a repository or on a
machine that matters.


### Signed compliance evidence

`POST /api/compliance/{framework_id}/evidence-package` requires
`OCTO_EVIDENCE_SIGNING_KEY`: a dedicated 32-byte Ed25519 private seed in
base64 or hex. Generate one with `openssl rand -base64 32`. It is deliberately
separate from JWT and `OCTO_MASTER_KEY`; losing it prevents new signatures
but does not make archived packages unverifiable because they embed the public
key. Pin the package `key_id` through an independent trusted record when
authenticity, rather than integrity alone, is required. The same key signs the
hash manifest of every generated report (and `/verify` only answers `valid` for
that key; an unusable value is logged as a warning and manifests go out unsigned)
([reports-and-compliance.md](reports-and-compliance.md#hash-manifest-and-signature));
without it manifests are written unsigned.
## Sensor and Agent client certificates (mTLS)

A sensor or an endpoint Agent (Lariska) authenticates with a bearer token —
the JWT its provisioning key is exchanged for. With
[#309](https://github.com/onixus/Shapoclyack/issues/309) it can also present a
**client certificate**, and the API checks that the certificate belongs to the
same sensor as the token: a token copied off a host is then useless without
that host's private key, and one host's certificate does not make another
sensor's token good. The procedure (rollout, rotation, revocation) is in
[operations.md](operations.md#sensor-client-certificates); this section is the
switches.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_AGENT_MTLS_CRL` | *(empty)* | Optional signed PEM CRL bundle for the API's own TLS listener. Requires a client CA; startup checks freshness/signatures and enables leaf CRL verification. Replace atomically and restart listeners on every update; ingress uses `ca.crl` in its auth Secret instead. See [TLS revocation](operations.md#tls-revocation-with-a-signed-crl-515) |
| `OCTO_AGENT_MTLS_MODE` | `off` | `off` — the token alone, as before; no certificate is read. `optional` — a presented certificate must be the token's sensor's own (`403` otherwise), a request without one passes: the migration mode. `required` — every sensor and Agent request needs one. A misspelt value refuses to start, in every environment |
| `OCTO_AGENT_MTLS_TRUSTED_PROXIES` | *(empty)* | Comma-separated IPs/CIDRs of the TLS-terminating door — Envoy Gateway the customer installed (profile A), or the boxed door's one `/32` — and nothing else: its nodes' addresses if it runs on hostNetwork, or a pod range only it gets. **Never the cluster's pod CIDR**, and never the boxed door's compose subnet: any pod with a trusted address that can reach the API port can forward a "verified" certificate. Two dictionaries are accepted from these peers and nowhere else: `ssl-client-verify` / `ssl-client-cert` / `ssl-client-subject-dn`, and `x-forwarded-client-cert`. Both on one request is a refusal, not a choice of one. Identity comes from the certificate SAN, not from the `URI` field. From any other peer the headers are ignored, as if nothing was presented. Parsed once at start; an entry that is not an IP or CIDR (a host name) refuses to start. Requires `OCTO_AGENT_MTLS_CLIENT_CA`. Separate from `OCTO_TRUSTED_PROXIES`, which only decides whose `X-Forwarded-For` keys a rate-limit bucket. Matched against the socket's own peer address, never the one uvicorn takes from `X-Forwarded-For` for peers in its `FORWARDED_ALLOW_IPS` — that variable has no effect on this list |
| `OCTO_AGENT_MTLS_CLIENT_CA` | *(empty; falls back to `OCTO_AGENT_MTLS_ISSUER_CERT`)* | PEM bundle of the CA(s) that issue sensor certificates. The API's own TLS listener asks clients for a certificate from it — in every `OCTO_AGENT_MTLS_MODE`, `off` included, since renewals present the current certificate — and a certificate an ingress forwards is checked against it again — so an `auth-tls-secret` pointed at the wrong CA does not widen who gets in. Every certificate in it is a trust anchor, an intermediate included. With an ingress (which forwards the leaf only), it must hold the **issuing** CA — or a root above `OCTO_AGENT_MTLS_ISSUER_CERT`, whose link the API supplies itself — and it is mandatory: without it a forwarded certificate is never believed, and `OCTO_AGENT_MTLS_TRUSTED_PROXIES` refuses to start |
| `OCTO_AGENT_MTLS_ISSUER_CERT` / `OCTO_AGENT_MTLS_ISSUER_KEY` | *(empty)* | CA certificate and unencrypted PEM key that sign CSRs at `POST /api/agent/certificate`. Both or neither. Use an intermediate that signs sensor certificates and nothing else — the API believes any certificate it signs that names a sensor. With `OCTO_AGENT_MTLS_CLIENT_CA` set, the issuer must be in that bundle or chain to it (intermediates may follow it in this file); otherwise start-up is refused, in every mode. Enrolled sensors present it after their leaf |
| `OCTO_AGENT_MTLS_TRUST_DOMAIN` | `shapoclyack` | The SPIFFE trust domain: a certificate names its sensor as `spiffe://<domain>/tenant/<tenant_id>/sensor/<agent_id>` (`/agent/` for a Lariska Agent). URIs of any other domain are not identities here |
| `OCTO_AGENT_MTLS_CERT_DAYS` | `30` | Lifetime of a certificate this API signs (1–365). The response says when to renew: two thirds in |
| `OCTO_AGENT_MTLS_EXPIRY_WARN_DAYS` | `7` | How early `GET /api/agents/summary` counts a sensor's newest certificate as `client_certs_expiring` |

**Refused at start**, in every environment: a mode that is not one of the
three; `required` with no way for a certificate to arrive (neither
`OCTO_AGENT_MTLS_TRUSTED_PROXIES` nor a TLS listener with a client CA);
`OCTO_AGENT_MTLS_TRUSTED_PROXIES` under `optional` or `required` without
`OCTO_AGENT_MTLS_CLIENT_CA` (or `OCTO_AGENT_MTLS_ISSUER_CERT`), or with an
entry that is not an IP or CIDR; one half of the issuer pair; a path that
does not exist.

**Which certificate is whose.** A certificate's identity is the SPIFFE URI in
its SAN, in the configured trust domain — the form the API signs and the one a
cert-manager `Certificate` is told to carry. A certificate without one (an
enterprise PKI that issues by host name) has no identity until a tenant admin
pins its fingerprint to a sensor (`POST /api/agents/{id}/certificates`).
Lookups are per tenant: one tenant's pin or revocation never touches another's
sensor.

**Refusals are `403`**, never `401`, with the reason in `X-Client-Cert-Error`:
`missing`, `revoked`, `expired`, `mismatch` (the certificate names, or is
pinned to, a different sensor), `unbound` (it names nobody), `no-identity` (the
legacy shared `OCTO_AGENT_TOKEN`, which has no sensor to bind to and is refused
under `required`), `enrolment-locked` (an operator revoked one of the sensor's
certificates; nothing without a certificate is accepted from it, in
`optional` as in `required`, until its enrolment is reset). A sensor answers
`401` by re-exchanging its key, which would succeed and be refused again at
the poll rate. Everything but `missing` and `enrolment-locked` is recorded as
`agent.certificate_refused` in the audit trail; those two are only logged,
because a fleet that has not enrolled yet polls every few seconds and a
locked sensor's revocation is already recorded — except `missing` for a
sensor that holds a live certificate on record, which is recorded once per
sensor per hour with `agent_holds_live_certificate: true`.

### Direct TLS on the API's listener

With `OCTO_API_TLS_CERT` / `OCTO_API_TLS_KEY` set (above), a mode other than
`off` and a client CA, the listener asks every client for a certificate —
`CERT_OPTIONAL`, never `CERT_REQUIRED`, because the console and the API
clients share the port and have none. A presented certificate from another CA
fails the handshake; a verified one reaches the application from the socket,
and no header can add one there.

### The sensor side

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_AGENT_TLS_CLIENT_CERT` / `OCTO_AGENT_TLS_CLIENT_KEY` | *(empty)* | PEM certificate and key the sensor presents on every call to the API. Both or neither. Re-read within a minute of changing on disk, so a cert-manager renewal needs no restart. Not presented from five minutes before its `not_after` on: the API's handshake (and ingress-nginx) refuses an expired one outright, so the sensor carries on as one without a certificate and logs that the file needs renewing |
| `OCTO_AGENT_MTLS_ENROLL` | `false` | The sensor makes its own P-256 key, enrols at `POST /api/agent/certificate`, writes the two files above (key `0600`; the certificate followed by its issuer) plus `<cert>.json`, and renews at the `renew_after` the API answered. A new pair is staged as `<file>.next` and moved in together; an interrupted move is finished at the next start, and a pair that does not load is dropped and enrolled again. Needs `cryptography` or the `openssl` binary on the host. Put the files on storage that survives a restart: a sensor that loses its key cannot enrol again while its old certificate is live |

The client certificate rides the same proxy-aware connection as everything
else (`OCTO_HTTPS_PROXY`, `OCTO_CA_BUNDLE`). A TLS-inspecting proxy re-signs
the connection and cannot forward a client certificate — put the API's host in
`OCTO_NO_PROXY` or exempt it from inspection.


### Optional AI operator and MCP

The local operator architecture and remaining acceptance gates are in
[local-operator.md](local-operator.md). Provider configuration is in
[local-operator-providers.md](local-operator-providers.md); the authenticated,
read-only MCP transport is in [mcp.md](mcp.md). Both features default to off.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_OPERATOR_ENABLED` | `false` | Enable operator configuration, personal durable sessions/history and the bounded pilot task API. The separate worker requires its own flag. |
| `OCTO_OPERATOR_PROVIDER` | `local` | `local`, `xai`, `openrouter`, `omnirouter`, or `openai_compatible` (any public HTTPS OpenAI-compatible endpoint); no automatic provider fallback. |
| `OCTO_OPERATOR_BASE_URL` | *(empty)* | Local defaults to `http://127.0.0.1:8080/v1`, xAI to `https://api.x.ai/v1`, OpenRouter to `https://openrouter.ai/api/v1`; OmniRouter and `openai_compatible` require an explicit administrator-owned HTTPS URL on a public host. Local accepts only private IP literals. xAI and OpenRouter reject any other base URL. |
| `OCTO_OPERATOR_MODEL` | `Qwen3.5-9B-Q4_K_M` | Model alias passed to the server; this name does not verify installed weights or provenance. Select a provider model explicitly for hosted mode. |
| `OCTO_OPERATOR_API_KEY` | *(empty)* | Deployment secret, required for hosted providers; redacted by the settings CLI. |
| `OCTO_OPERATOR_ALLOW_EXTERNAL` | `false` | Explicitly permit hosted inference. Local mode never falls back to it. |
| `OCTO_OPERATOR_TIMEOUT_SECONDS` | `120` | Total request deadline, positive and at most 120 seconds. |
| `OCTO_OPERATOR_MAX_RESPONSE_BYTES` | `262144` | Maximum decoded provider response, at most 1 MiB. |
| `OCTO_OPERATOR_MAX_INPUT_CHARS` | `24000` | Input character budget; does not replace tokenizer-based context validation in the future worker. |
| `OCTO_OPERATOR_MAX_OUTPUT_TOKENS` | `1024` | Requested generation cap, at most 8192. The final worker must reserve this inside its 8192-token total context. |
| `OCTO_OPERATOR_EMBEDDINGS_ENABLED` | `false` | Enable the separate local CPU embedding client and semantic retrieval; exact retrieval remains available without it. |
| `OCTO_OPERATOR_EMBEDDINGS_BASE_URL` | `http://127.0.0.1:8084/v1` | Administrator-owned private IP endpoint; never supplied by chat/model output. |
| `OCTO_OPERATOR_EMBEDDINGS_MODEL` | `Qwen3-Embedding-0.6B` | Required local embedding alias; no hosted fallback. |
| `OCTO_OPERATOR_EMBEDDINGS_REVISION` | *(empty)* | Immutable 40-character upstream revision; required when embeddings are enabled. |
| `OCTO_OPERATOR_EMBEDDINGS_MODEL_SHA256` | *(empty)* | Independently verified model artifact SHA-256; required when embeddings are enabled. |
| `OCTO_OPERATOR_EMBEDDINGS_DIMENSIONS` | `1024` | Expected vector width; mismatched model responses are refused. |
| `OCTO_OPERATOR_EMBEDDINGS_TIMEOUT_SECONDS` | `30` | Bounded embedding request timeout. Failure remains unavailable/unknown, not a successful semantic result. |
| `OCTO_OPERATOR_EMBEDDINGS_MAX_RESPONSE_BYTES` | `2097152` | Maximum decoded embedding response bytes. |
| `OCTO_OPERATOR_RUNTIME_MANIFEST_PATH` | *(unset)* | Deployment-owned read-only startup integrity record; absent means runtime integrity was not checked. |
| `OCTO_OPERATOR_RUNTIME_MANIFEST_SHA256` | *(empty)* | Independently trusted SHA-256 of that record. A mismatch or unhealthy/mismatched live model makes readiness unavailable. |
| `OCTO_MCP_ENABLED` | `false` | Expose authenticated read-only tools at `/api/mcp`. Independent of inference enablement. |
| `OCTO_MCP_ALLOWED_ORIGINS` | *(empty)* | Exact comma-separated browser origins permitted at the MCP endpoint. Native clients may omit Origin. |

`GET /api/operator/status` requires a tenant-authenticated viewer. Without a
trusted startup record it reports `runtime_status=not_checked` and
`analysis_available=false`. With a record, bounded private health/model probes
check its integrity binding, live alias/context and enabled embedding health;
invalid or unavailable runtime state remains unavailable. `analysis_available`
requires verified runtime readiness and the separate worker flag.
`task_submission_enabled` is a configuration switch, `quality_status` remains
`quality_unverified`, and `durable_sessions_available=true` describes storage.
Readiness does not establish model quality or a worker's successful execution.
No endpoint address or credential is returned. Disabled
returns 404; invalid enabled configuration returns 503. Startup validates an
enabled provider configuration before accepting traffic.


### Standalone operator service

[Durable operator service](local-operator-service.md) documents migration, API,
separate worker, cancellations, recovery and retention. No worker starts in the API
process.

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_OPERATOR_WORKER_ENABLED` | `false` | Permit the separate worker and pilot task admission. Requires `OCTO_OPERATOR_ENABLED=true`. |
| `OCTO_OPERATOR_WORKER_POLL_SECONDS` | `2` | Poll period, finite and positive, at most 60 seconds. In-flight cancellation checks occur at most 2 seconds apart. |
| `OCTO_OPERATOR_WORKER_LEASE_SECONDS` | `180` | Claim lease; must exceed provider timeout by at least 30 seconds and be at most 3600 seconds. Expired work becomes interrupted, never automatically replayed. |
| `OCTO_OPERATOR_QUEUE_LIMIT` | `20` | Per-tenant total queued plus running tasks, 1..100. Replay of the same request does not consume another slot. |
