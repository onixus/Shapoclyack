# Pulse plugins

Rhai plugins that Shapoclyack hands to Pulse with `--script-dir`
([ADR 0002](adr/0002-replacing-nmap-functions.md), [#544](https://github.com/onixus/Shapoclyack/issues/544)).
Content covers weak SSH advertisements, verified Ed25519 host-key
observations, anonymous FTP, cleartext capabilities, plain HTTP TRACE and
security headers, unauthenticated service status/listing endpoints, broker and
directory negotiation, SMB dialect/signing and MS17-010 status hypotheses,
unauthenticated Elasticsearch, OpenSearch, MinIO and Neo4j HTTP documents,
plain-HTTP Git metadata and Apache server-status,
RDP negotiation/type2 inventory, VNC security advertisements, X11 setup
acceptance, and standalone UDP SNMP inventory.
The official scripts are git content in `scanner/pipeline/pulse_data/plugins/`.
Release images do not copy that directory. `scripts/fetch-pulse-plugins.sh`
installs them, and any further repositories you name, into
`/var/lib/shapoclyack/pulse-plugins` (or `service_probe.pulse.plugins_dir` /
`OCTO_PULSE_PLUGINS_DIR`). A checkout of this repository still runs from the
tree until one of those is set, so an enrichment volume mounted over
`scanner/data` cannot hide the scripts.

On by default wherever Pulse runs (`service_probe.backend: pulse`, the only
backend). Off with `service_probe.pulse.plugins: false` (also per
speed profile under `profiles.<mode>.pulse.plugins`). The directory and the
source list are not per-profile settings.

## Content from git

```bash
PULSE_PLUGINS_REF=<tag-or-commit> \
PULSE_PLUGINS_COMMIT=<40-character commit> \
  scripts/fetch-pulse-plugins.sh /var/lib/shapoclyack/pulse-plugins
```

`PULSE_PLUGINS_REPO` defaults to `https://github.com/onixus/Shapoclyack.git`
and `PULSE_PLUGINS_PATH` to `scanner/pipeline/pulse_data/plugins`. A different
repository defaults to its root. `https`, `ssh`, `file` and `git@host:path`
are accepted. A URL with a password, a query, a fragment, or plain `http`,
is refused.

Your own plugins are another source. List the repository you trust first.
A later file with the same name is not installed; the receipt records the
collision. Names are the file stem: a letter, then letters, digits, `_` or
`-`, at most 64 characters. A file larger than 64 KiB, a symlink, or anything
that is not a regular `*.rhai` in that directory is left out.

```yaml
service_probe:
  pulse:
    plugins_dir: /var/lib/shapoclyack/pulse-plugins
    plugin_sources:
      - name: official
        repo: https://github.com/onixus/Shapoclyack.git
        ref: v1.2.0
        commit: "<40-character commit>"
        path: scanner/pipeline/pulse_data/plugins
      - name: acme
        repo: https://git.example/sec/pulse-plugins.git
        ref: v3
        commit: "<40-character commit>"
```

The same list can be a JSON file in `PULSE_PLUGINS_SOURCES`, or the two fields
on the System page ([console](ui.md#pulse-plugin-repositories), platform
admin, `PUT /api/config`). Saving there records an installation override for
scans that run on the API host. A sensor is not sent the directory or the
list: it keeps the directory and the receipt installed on that sensor.
When `plugin_sources` is non-empty, a run whose directory receipt is a
different set does not load the plugins. A branch or tag must name `commit`,
the full 40-character id that ref must resolve to. A ref that is itself that
id is enough, and the fetch checks it exactly after fetch. A mismatch, or a
missing pin, refuses the install before trusting the tree; a missing pin is
refused before git runs. `SHAPO_PULSE_ALLOW_MUTABLE_REFS=1` is the only
opt-in that accepts a moving branch or tag, and only for a local development
checkout. Any other value is refused. The opt-in is not inferred from the
host name or the working directory. Kubernetes, Helm and an air-gapped
install do not set it.

With that opt-in, an empty `commit` still accepts the commit the fetch
resolved. Without it, an empty `commit` is not a pin. A run whose
`plugin_sources` list is non-empty then loads no plugins, including when
`.shapoclyack-plugins.json` already records the commit that was fetched.
Copy that id into `commit` (or use it as `ref`). The files stay; a new fetch
is not required. An empty `plugin_sources` list is unchanged, and a saved row
with an empty `commit` still validates. Do not set
`SHAPO_PULSE_ALLOW_MUTABLE_REFS` on a sensor or in a cluster to turn the
plugins back on. A set `commit` that differs from the receipt is refused
either way. The fetch stages the tree beside the
destination when that parent is writable, and inside the
destination when it is a mount or the parent cannot be written. It swaps the
tree in only after every source has been checked out. A failed swap puts the
previous files back. `OCTO_HTTPS_PROXY`, `OCTO_HTTP_PROXY`,
`OCTO_NO_PROXY` and `OCTO_CA_BUNDLE` apply, as they do for nuclei templates
([air gap](air-gap.md#6-pulse-plugins)).

`adapter.plugins.content` in `pulse/raw.json` records each source's name,
repository (userinfo and query stripped), ref, commit and path.

## Released content and engine dependency

These capabilities require signed [Pulse v1.4.0](https://github.com/onixus/GenDec/releases/tag/v1.4.0),
produced from merged GenDec#39. Dockerfiles, publish workflows and all four
checksum pins select v1.4.0 after verifying its Sigstore workflow/tag identity
and each downloaded archive. Source and released CLI fixtures do not establish
installed sensor or fleet acceptance.

## Plugins

| Plugin | Finds | Severity | Replaces |
|---|---|---|---|
| `shapo_ssh_algorithms` | Weak key-exchange, host-key, cipher and MAC algorithms in the server's KEXINIT | MEDIUM broken (`diffie-hellman-group1-sha1`, `ssh-dss`, `3des-cbc`, `arcfour*`, `hmac-md5`, …), LOW deprecated (CBC ciphers, `diffie-hellman-group14-sha1`, `ssh-rsa` as the only RSA signature) | the weakness half of `ssh2-enum-algos` |
| `shapo_ssh_banner` | SSH protocol 1 (`SSH-1.5` HIGH, `SSH-1.99` MEDIUM), OpenSSH older than 7.0 (LOW: distributions backport fixes without changing the banner, so it is a hint to check the package) | see left | GenDec `ssh_audit` (derived, MIT) |
| `shapo_ftp_anonymous` | The server accepts `USER anonymous`: reply codes are parsed, and the answer to `PASS` (or to `USER`, for a server that logs in at once) must be `230`; a `230` in a multi-line greeting does not count | MEDIUM | `ftp-anon`, without the directory listing |
| `shapo_http_trace` | The server answers `TRACE /` over plain HTTP with `200` and echoes a marker header in the body (a catch-all that answers 200 without echoing is not reported; HTTPS is out of the sandbox's reach; a hang-up on TRACE reads as refused (no finding, no error; it is not evidence that a fix worked, so a server that resets for another reason also reads clean), a non-HTTP reply is an error; an echo server answering every request with 200 is a false positive the plugin cannot tell apart) | LOW | `http-trace` (the TRACE half of `http-methods`) |
| `shapo_cleartext_services` | Telnet (HIGH); FTP, POP3, IMAP without a way to start TLS (MEDIUM), judged only when the capability command (`FEAT` 211, `CAPA` +OK, `CAPABILITY` OK, `EHLO` 250) was accepted, otherwise an error, not a finding; SMTP with `AUTH` but no STARTTLS (MEDIUM), without both (LOW) | see left | nothing in `default,safe` |
| `shapo_smb_exposure` | SMB / NetBIOS session service answers (by detected service; the port number counts only when the scan could not name the service) | LOW | GenDec `smb_netbios_exposure_audit` (derived, MIT) |
| `shapo_remote_admin_exposure` | RDP or VNC (confirmed from the `RFB` greeting) answers (same gate rule) | LOW | GenDec `rdp_vnc_exposure_audit` (derived, MIT) |
| `shapo_smb_signing` | Selected SMB2 NEGOTIATE response does not require signing; offers SMB 2.0.2 and 2.1 | MEDIUM | signing-policy portion of `smb2-security-mode` |
| `shapo_smb1` | SMB1-only NEGOTIATE explicitly selects NT LM 0.12 | MEDIUM | SMB1-support portion of `smb-protocols` |
| `shapo_rdp_negotiation` | X.224 negotiation accepts standard RDP security without mandatory NLA | MEDIUM | standard-security acceptance; not full `rdp-enum-encryption` |
| `shapo_ssh_hostkey` | Verified curve25519-sha256 / Ed25519 exchange signature and SHA256 host-key fingerprint | INFO inventory; no known-host trust | Rhai plugin row |
| `shapo_snmp_info` | One UDP SNMPv2c `public` GET of sysDescr/sysName | INFO; standalone/native UDP, not production adapter enrichment | Rhai plugin row when standalone output is adapted |
| `shapo_smb_protocols` | SMB1 and SMB2 2.0.2/2.1/3.0/3.0.2/3.1.1 selections/signing, including RFC1002 on 139 | MEDIUM when signing is not required; otherwise INFO inventory | Rhai plugin row |
| `shapo_ms17_010` | Anonymous IPC$/FID0 Peek status indication | Positive hypothesis only; every non-indicator/error UNKNOWN, never patch proof | Rhai plugin row |
| `shapo_rdp_ntlm_info` | X.224→TLS→CredSSP NTLM type2 host/domain/DNS/build/time fields | INFO unauthenticated inventory; no type3/credentials/session | Rhai plugin row |
| `shapo_vnc_security` | RFB3.3/3.7/3.8 security-type advertisements | MEDIUM hypothesis when None is advertised; no security selection or desktop session | Rhai plugin row |
| `shapo_redis_info` | Unauthenticated Redis-compatible `INFO SERVER` response | LOW information disclosure; does not check keys or writes | Separately reports the INFO access check |
| `shapo_memcached_stats` | Unauthenticated TCP Memcached `stats` response | LOW statistics disclosure; no item access, writes or UDP test | Separately reports the stats access check |
| `shapo_rsync_modules` | Unauthenticated list of rsync daemon modules | LOW listing disclosure; module access and files are not checked | Nuclei `rsync-list-modules`, narrowed to a complete protocol reply |
| `shapo_zookeeper_envi` | Unauthenticated ZooKeeper `envi` diagnostic | LOW environment disclosure; znode access is not checked | Nuclei `exposed-zookeeper`, narrowed to the diagnostic |
| `shapo_clickhouse_ping` | Complete unauthenticated ClickHouse HTTP `/ping` response | LOW; queries and the native protocol are not checked | Separate status-access check |
| `shapo_mongodb_hello` | Parsed unauthenticated MongoDB `hello` response | LOW; databases and documents are not read | Separate status-access check |
| `shapo_etcd_version` | Parsed unauthenticated etcd `/version` response | LOW; key-value ranges and writes are not checked | Separate status-access check |
| `shapo_docker_version` | Parsed unauthenticated Docker Engine `/version` response | LOW; containers, images and mounts are not accessed | Separate status-access check |
| `shapo_prometheus_ready` | Unauthenticated Prometheus build information | LOW; metrics and PromQL are not queried | Separate status-access check |
| `shapo_grafana_health` | Unauthenticated Grafana health response | LOW; dashboards and administration are not accessed | Separate status-access check |
| `shapo_jenkins_anonymous` | Anonymous Jenkins `whoAmI` response | LOW; jobs, login and console script are not used | Separate anonymous-access check |
| `shapo_consul_status` | Unauthenticated Consul leader status | LOW; catalog, ACL tokens and key-value data are not read | Separate status-access check |
| `shapo_vault_health` | Parsed Vault health response without credentials | LOW; secrets, tokens, init and unseal are not used | Separate status-access check |
| `shapo_kube_version` | Unauthenticated Kubernetes API `/version` response | LOW; API objects, exec and kubelet are not accessed | Separate status-access check |
| `shapo_kafka_apiversions` | Successful Kafka ApiVersions negotiation | LOW; topics, produce and fetch are not used | Separate protocol check |
| `shapo_mqtt_anonymous` | MQTT CONNECT accepted without credentials | LOW; subscribe and publish are not attempted | Separate anonymous-access check |
| `shapo_amqp_start` | AMQP 0-9-1 `connection.start` response | LOW protocol confirmation only; no login or queue operation | Separate protocol check |
| `shapo_ldap_rootdse` | Parsed anonymous LDAP RootDSE search entry | LOW; users, subtree search and bind are not attempted | Separate read-only directory check |
| `shapo_winrm_http` | WinRM authentication challenge with both protocol indicators | LOW; credentials and SOAP commands are not used | Separate service confirmation |
| `shapo_x11_noauth` | X11 initial connection accepted without authorisation | MEDIUM; no screen, input or window access is attempted | Separate anonymous-access check |
| `shapo_http_headers` | Missing `X-Content-Type-Options` and frame/CSP protection on selected plain-HTTP statuses | LOW; HTTPS, HSTS and CSP quality are not assessed | Separate header check |
| `shapo_ollama_tags` | Unauthenticated Ollama model listing | LOW; generation, pull and chat are not used | Separate listing-access check |
| `shapo_couchdb_root` | Unauthenticated CouchDB welcome document | LOW; databases, users and writes are not accessed | Separate status-access check |
| `shapo_nomad_status` | Unauthenticated Nomad leader status | LOW; jobs, nodes and peers are not queried | Separate status-access check |
| `shapo_influx_health` | InfluxDB ping with a product header and, when present, version document | LOW; queries, writes and credentials are not used | Separate status-access check |
| `shapo_nats_info` | NATS CONNECT/PING accepted without credentials | LOW; subscribe and publish are not attempted | Separate anonymous-access check |
| `shapo_neo4j_discovery` | Neo4j Bolt version selection on an unnamed port 7687 | LOW protocol confirmation; no HELLO, LOGON or graph query | Separate protocol check |
| `shapo_rabbitmq_mgmt` | Unauthenticated RabbitMQ management `whoami` | LOW; overview, queues and users are not read | Separate status-access check |
| `shapo_gitlab_health` | Exact unauthenticated GitLab health response | LOW; readiness, projects and users are not queried | Separate status-access check |
| `shapo_harbor_health` | Parsed Harbor health document | LOW; projects, repositories and image catalog are not read | Separate status-access check |
| `shapo_portainer_status` | Parsed Portainer system status | LOW; endpoints, stacks and updates are not accessed | Separate status-access check |
| `shapo_sonarqube_status` | Parsed SonarQube system status | LOW; health, components and migration are not accessed | Separate status-access check |
| `shapo_keycloak_realm` | Unauthenticated administrative realm listing | LOW; users and clients are not read | Separate listing-access check |
| `shapo_rancher_status` | Exact unauthenticated Rancher ping response | LOW; clusters and nodes are not queried | Separate status-access check |
| `shapo_elasticsearch_root` | Unauthenticated Elasticsearch root document (`tagline` exactly `You Know, for Search`, plus a `version` member) | LOW; indices, nodes and queries are not accessed | Separate status-access check |
| `shapo_opensearch_root` | Unauthenticated OpenSearch root document (`distribution` exactly `opensearch`, plus a `version` member) | LOW; indices, nodes and queries are not accessed | Separate status-access check |
| `shapo_minio_health` | MinIO liveness response with a `Server: MinIO` header | LOW; buckets, objects and cluster health are not accessed | Separate status-access check |
| `shapo_neo4j_http` | Unauthenticated Neo4j HTTP discovery document with `neo4j_version` | LOW; Bolt, Cypher and databases are not accessed | Separate status-access check. Bolt stays `shapo_neo4j_discovery` on unnamed port 7687 |
| `shapo_http_git` | Plain-HTTP `/.git/HEAD` whose body is one `ref: refs/` line | LOW; objects, packs and history are not read. Any other HTTP status, including a 200 that is not that line, is clean | `http-git`, narrowed to one ref line over plain HTTP |
| `shapo_http_server_status` | Plain-HTTP Apache `server-status` title | LOW; the scoreboard and the host name are not copied. A 200 without that title is clean | `http-apache-server-status` over plain HTTP only |
| `shapo_http_webdav` | Plain-HTTP `PROPFIND /` with `Depth: 0` returning `207 Multi-Status` | LOW; listing depth, PUT, DELETE and MOVE are not attempted. Any other status, including `200`, is clean | `http-webdav-config` narrowed to one safe depth-0 request |
| `shapo_socks_noauth` | SOCKS5 method negotiation selects no authentication | LOW; CONNECT, BIND and UDP ASSOCIATE are not sent | Separate protocol check |
| `shapo_enip_identity` | EtherNet/IP List Identity response with one complete identity item | LOW; register session, CIP read and write are not attempted | Separate protocol check |
| `shapo_http_methods` | Dangerous methods advertised in the `Allow` header of an `OPTIONS /` reply | LOW; actual usability on every resource is not tested | `http-methods` narrowed to PUT/DELETE/CONNECT tokens |
| `shapo_http_cookie_flags` | `Set-Cookie` header returned without `HttpOnly` on plain HTTP | LOW; the cookie value and `Secure` are not assessed | `http-cookie-flags` narrowed to the HttpOnly attribute |
| `shapo_http_cors` | `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` | LOW; other CORS combinations are not reported | `http-cors` narrowed to the wildcard-with-credentials case |
| `shapo_http_ntlm_info` | NTLM type2 challenge returned after an unauthenticated type1 over plain HTTP | LOW; type3, credentials and session are not attempted | `http-ntlm-info` narrowed to the type2 prefix |
| `shapo_http_svn` | Exposed `/.svn/wc.db` whose body starts with the SQLite file signature | LOW; database contents and repository access are not read | `http-svn-info` narrowed to the working-copy database signature |
| `shapo_smb_os` | SMB1 NEGOTIATE reply containing a Native OS string | LOW; the OS string value, host name and shares are not copied | `smb-os-discovery` narrowed to the negotiate Native OS field |
| `shapo_cassandra_ready` | CQL `STARTUP` without credentials answered with `READY` | LOW; queries, keyspaces and writes are not attempted | `cassandra-info` narrowed to the anonymous startup reply |
| `shapo_jdwp_handshake` | Echoed `JDWP-Handshake` on the debug port | LOW; JDWP commands and code execution are not sent | `jdwp-info` narrowed to the handshake echo |
| `shapo_mssql_prelogin` | Complete TDS PRELOGIN response from the engine | LOW; login, queries and commands are not sent | `ms-sql-info` narrowed to prelogin |
| `shapo_oracle_tns_version` | Oracle TNS listener answers a `VERSION` request | LOW; the version value, CONNECT_DATA user, service and queries are not sent | `oracle-tns-version` narrowed to the version packet |
| `shapo_modbus_identity` | Modbus function 43 read-device-identification response | LOW; register read and write are not attempted | `modbus-discover` narrowed to one safe function |
| `shapo_rmi_registry` | JRMP handshake protocol-ok marker from a Java RMI registry | LOW; remote object names and invocation are not attempted | `rmi-dumpregistry` narrowed to the handshake |
| `shapo_epmd_names` | Erlang Port Mapper Daemon `names` reply containing a node entry | LOW; node names and RPC connections are not copied | `epmd-info` narrowed to the names command |
| `shapo_iscsi_text` | iSCSI Login request without credentials answered with a Login Response | LOW; session, digest negotiation and LUN access are not attempted | `iscsi-info` narrowed to an unauthenticated login |
| `shapo_nbd_hello` | NBD new-style handshake returns the `INIT_PASSWD` magic | LOW; export name and data operations are not sent | `nbd-info` narrowed to the handshake |
| `shapo_drda_exchange` | DRDA Exchange Server Attributes Reply (`EXCSATRD`) | LOW; SQL, security and database access are not attempted | `drda-info` narrowed to EXCSAT |
| `shapo_giop_locate` | CORBA GIOP/IIOP endpoint answers a `LocateRequest` | LOW; object method invocation is not performed | `giop-info` narrowed to LocateRequest |

The two exposure plugins still claim reachability only. Negotiation and
inventory observations do not establish relay/exploitability, trusted identity,
authenticated access or patch state. The current Rhai output contract is
findings-only: every returned map is adapted as a `pulse-plugin` report row.
INFO severity is normalized to `unknown`; it is not a separate neutral
observation record, even when the semantic result is inventory. A standalone
Pulse JSON output must not be confused with the scanner adapter's production
`vulnerabilities.json` representation. The scoped RDP X.224 inventory check is
scanner-native and writes only to `observation_receipt.json`; it does not use a
Rhai return map or create a finding row. This does not alter the findings-only
contract for the remaining Rhai plugins.

Pulse's own rules already raise `exposure` findings for SMB and RDP (the
EternalBlue and BlueKeep hypotheses); the plugin findings are separate rows
under their own detector and are not merged with those.

## Sandbox capabilities and remaining gaps

GenDec#39 adds `probe_send_hex` and `probe_udp_hex`: strict hex
requests and byte-preserving hex replies, restricted to the bound numeric IP
and port, with a shared eight-exchange budget. TCP connect/write/read share one
50–5000 ms deadline; UDP uses a connected peer and the same deadline, send
limit (4 KiB) and receive limit (16 KiB). Negotiation plugins request
1500 ms. The SNMP plugin uses UDP explicitly; UDP support does not make TCP completion
receipts interchangeable with UDP results.

Pulse v1.3.0 historically had text-only UTF-8 payloads, sanitised replies,
no UDP API and a timeout reset on each read. Those measured restrictions
explain the original GenDec#38 gap; GenDec#39 addresses the engine mechanisms,
not all protocol coverage. The existing SSH algorithm plugin continues to
parse sanitised ASCII name lists; it does not use the new binary API.

Stateful native helpers use scoped dialogues with an absolute deadline up to
5 seconds, total plaintext caps of 4 KiB sent/16KiB received and 64 KiB wire caps
per direction. Buffered TLS reads also check the deadline. They do not grant
an arbitrary host, second port, filesystem or process capability.

Remaining limits include SSH known-host trust/other algorithms, full RDP
security/authentication and VNC session acceptance. FTP PASV still needs a
second port and is not implemented. The cleartext plugin only observes
capabilities; native TLS enumeration separately performs bounded STARTTLS
upgrades ([TLS contract](pulse-endpoints.md#optional-tls-suite-enumeration)).
The [v1.3.0 reference corpus](pulse-backend.md#reference-corpus-nmap-versus-pulse-541)
is immutable historical evidence, not candidate or deployed acceptance.

### How `shapo_ssh_algorithms` reads a binary reply

It sends `SSH-2.0-shapoclyack_audit` and then bytes that are not a valid packet.
The server has already queued its `KEXINIT`, answers with it, and drops the
connection on the garbage, so the call ends at EOF rather than at the read
timeout. The name-lists arrive with their length prefixes turned into dots and one
printable (or replacement) character, so they cannot be split by position. They are
split by what survives: `,` between names and a run of two or more dots between
lists, and one leftover character in front of a list's first name is tolerated
when matching. `tests/test_pulse_plugins_files.py` runs the plugin against a stub
server whose list lengths and cookie change on every connection, with a weak name
first in every list, which is the case a naive parse loses.

## How Shapoclyack runs them

`scanner/pipeline/pulse_plugins.py` and `pulse_probe.run_pulse_probe`:

- `--script-dir <plugins dir>` on every invocation. Pulse loads that directory
  **plus** `./scripts` and `$HOME/.pulse/scripts`; the process therefore runs with an
  empty temporary directory as both its working directory and its `HOME`. Bare
  `--scripts` is never used.
- Once per run, each file goes through `pulse plugin check`. Pulse loads **every**
  script of the directory it is given that compiles, whatever the check said, so it is
  given a temporary directory holding copies of the accepted files only; the sha256 in
  the receipt is that of the copy. If none is accepted, `--script-dir` is not passed.
- Every path in the command is absolute: Pulse runs in its private directory, and a
  relative `output_dir` (the default, `scanner/output`) would point into it.
- A finding from a plugin that is not in the offered set is dropped with a warning.
- The set of plugins that **run** (`adapter.plugins.digest`, the digest of the
  accepted files, `""` for none) is part of `chunk_key` and of the resume decision:
  hosts probed with other plugins (or none, because every check failed that time) are
  probed again. On a host without a Pulse binary the check cannot be asked and the
  receipt's `offered_digest` (the files on disk) is compared instead.
- **Time.** Pulse runs the plugins after the scan, one open port and one plugin at a
  time, never concurrently. GenDec#39 applies one deadline per
  network call, including text calls. The old v1.3.0 per-read timeout allowed
  trickling responses to last 14.5 s for a nominal 1500 ms call; this is
  historical evidence, not the current deadline contract.
  A chunk therefore gets `endpoints * 10` seconds added to the process timeout,
  capped at 30 minutes (`PLUGIN_SECONDS_PER_ENDPOINT`, `PLUGIN_BUDGET_CAP_SECONDS`):
  an allowance for ordinary servers, not a worst case. The services behind the open
  ports are not known when a chunk is cut, so every endpoint is counted. When Pulse
  still overruns, the chunk is **unresolved**, not a crash: no success receipt, its
  hosts are reported through `on_unresolved` and probed again on `--resume`, the
  crash-loop counter (exits without JSON) is neither advanced nor reset by it, and
  `pulse/raw.json` marks the chunk `timed_out`. A verification then finds no receipt
  (`endpoint_not_probed`). Three timed-out chunks in a row stop the stage
  (`PulseTimeoutLoopError`, a subclass of `PulseCrashLoopError`) with a message naming
  what to change (`runtime.nse_timeout_seconds`, `chunk_hosts`, the plugins switch):
  each further chunk would cost two attempts of up to 40 minutes to give the same
  answer. Hosts finished earlier stay done; `--resume` asks again for the rest. What the tests check about the plugin files is stated as
  such: call *sites* (at most four per file), literal timeouts (at most 1500 ms),
  and `ports()` empty. They do not prove how many calls one run makes.

### Scan policy

The plugins' connections are not paced by `--rate` and are not counted by
`--host-parallel`. They are serial, so `max_host_concurrency` holds without help.
`per_host_rate` ("packets aimed at any single host") cannot be honoured for a burst
of up to eight connections a plugin run, so a policy with that ceiling turns the
plugins off in every speed profile (`scan_policy.apply_policy`). `skip_service_probe`
already skips the whole Pulse stage.

### The receipt

`pulse/raw.json` → `adapter.plugins`:

```json
{
  "requested": true, "active": true, "dir": ".../pulse_data/plugins",
  "digest": "<sha256 of the plugins that run; empty if none>",
  "offered_digest": "<sha256 of the files on disk>", "unavailable": null,
  "loaded":   [{"name": "shapo_ftp_anonymous", "sha256": "..."}],
  "rejected": [{"name": "...", "sha256": "...", "reason": "Compilation error: ..."}],
  "errors":   [{"plugin": "shapo_ssh_algorithms", "message": "Runtime error: ...",
                "position": "line 135, position 9",
                "chunk": "<chunk key>", "hosts": ["10.0.0.5"], "ports": [22]}]
}
```

Pulse prints a plugin's runtime error on stderr as `plugin error — <plugin>: <error>`
and does not say which endpoint it was for, so each error carries the hosts and
ports of the invocation that printed it. That is deliberately coarse: the error is
held against every host and port of the chunk (the safe direction, since an error means
"did not look"), so one failing endpoint costs the coverage of its neighbours in the
same invocation; a smaller `chunk_hosts` narrows the noise. **A plugin that cannot complete a probe
`throw`s** (connection refused, empty reply, the server hung up) instead of
returning nothing: nothing returned reads as "looked, clean", and that is what a
verification would otherwise credit. The one documented exception is `shapo_http_trace`: a
server that hangs up on `TRACE` has refused the method, so it returns clean without an error,
which means it cannot confirm that a fix worked (a reset for another reason reads the same).

## In the report and the tracker

A plugin return value is not a CVE, but the scanner adapter currently treats
every Rhai map as a plugin finding. Pulse names it `SCRIPT-<NAME>`; in
`vulnerabilities.json` the row has `cve: ""`, `source: "pulse-plugin"`,
`script_id: "pulse-plugin:<plugin>"`, `finding_class: "plugin_script"` and
`ruleset_version: "sha256:<hex of the plugin file>"`. Severity is normalised:
`critical|high|medium|low` pass, `info` and anything a plugin invents become
`unknown` in the report. In `finding_evidence.json` the row is projected as an
observation of kind `plugin_report` whose rule is `plugin:<name>`; this sidecar
does not turn it into a separate informational channel or remove its report-row
semantics. A non-vulnerability native observation requires a separate output
contract.

The Redis plugin asks only for `INFO SERVER` and checks the RESP bulk length and
server-version field. A complete `NOAUTH` or `NOPERM` reply denies that command;
other errors, unexpected replies and truncation are inconclusive. A positive
result does not show whether the caller can read or write keys. The Memcached
plugin sends `stats` and `quit` over TCP and requires a complete `END`-terminated
response containing a version or pid field. An error or incomplete response is
inconclusive. It does not prove item access or UDP amplification. Neither plugin
stores the returned server statistics as evidence. These checks are independent
from Nuclei and its findings may therefore appear separately in a report.
On 2026-10-29, local standalone Pulse 1.4.0 was exercised against Redis 7.4.12
and Memcached 1.6.45 in disposable containers bound to loopback. Both plugins
reported their unauthenticated commands; after Redis `requirepass` was enabled,
the Redis plugin reported no finding. This checks these local configurations,
not production adapter or fleet acceptance.

The rsync check requests a module listing and requires a complete protocol
response; module names are not stored in evidence. An empty list does not prove
that an unlisted module is inaccessible. The ZooKeeper check issues `envi` and
requires a version field; the response is not retained in evidence. A disabled
or malformed diagnostic is inconclusive, not a negative znode-access verdict.
Both reimplementations use nuclei-templates v9.9.4 (see `NOTICE` for provenance).
On 2026-10-29 standalone Pulse 1.4.0 was exercised against rsync 3.5.0 and
ZooKeeper 3.9.3 on loopback: listable/enabled configurations produced findings,
a hidden rsync module produced no finding, and blocked `envi` was inconclusive.
These are local service checks, not production adapter or fleet acceptance.

### Verification (`pulse-plugin` detector)

A verification re-scan may close a finding that a plugin made only if its run
shows (`api/services/verification_coverage.py`):

1. `adapter.plugins.loaded` lists that plugin with the **same sha256** the finding
   was made with (an edited plugin is a different check: `plugin_changed`;
   a finding with no recorded sha: `plugin_version_not_recorded`; not loaded:
   `plugin_not_loaded`);
2. a success receipt (`completion`) for the host and port (`endpoint_not_probed`);
3. an `open[]` row for the endpoint that the plugin's own gate accepts
   (`plugin_not_applicable`; the service is compared exactly, as the plugins do, and the
   banner in lower case, as the gates do): a plugin returns silently on a service it does not
   handle, which is not a look. The gates are mirrored in
   `pulse_plugins.APPLICABILITY`, and a test reads them out of the `.rhai` files and
   fails if the two differ;
4. no entry in `adapter.plugins.errors` for that plugin on a chunk that held the
   endpoint (`plugin_error`).

No database migration: `vulnerabilities.detectors` is JSON and the detector name is
a string.

## Writing or changing a plugin

The phased backlog, the gate shape the tests parse, and the checks still to
write are in [Фазы плагинов Pulse](pulse-plugin-phases.ru.md). This section
is the contract those phases follow.

- Name the file `shapo_<what>.rhai` and make `name()` return the same string: it is
  the `cve_id` suffix and the detector reference. A test fails otherwise.
- `ports()` returns `[]` (a test requires it: the applicability table does not model
  a port filter) and the plugin gates on `service` / `banner` in `run()`, so a service
  on a non-standard port is still checked and an unrelated port costs no connection.
  Add the gate to `pulse_plugins.APPLICABILITY` in the same change.
- A probe that fails `throw`s. Keep to one network call per path through `run()`;
  `probe_send` / `probe_recv` with a timeout of 1500 ms or less, no `http_get`. (The
  tests count call sites and read the literal timeouts; they cannot count calls.)
- ASCII source, and no escape that names a byte above `0x7F`.
- Licence header: Apache-2.0 (`// SPDX-License-Identifier: Apache-2.0`) for ours;
  a file derived from a GenDec script carries `SPDX-License-Identifier: MIT`, names
  the GenDec script and what changed, and is listed in `NOTICE` and
  [third-party.md](third-party.md).
- `pulse plugin check scanner/pipeline/pulse_data/plugins/<file>` must pass
  (`tests/test_pulse_plugins_files.py` runs it when a binary is available:
  `OCTO_PULSE_BIN=/path/to/pulse python -m pytest tests/test_pulse_plugins_files.py`).
- Changing a plugin means re-recording the Pulse side of the corpus
  (`RECORD_PARTS=pulse`, see [Pulse backend](pulse-backend.md#reference-corpus-nmap-versus-pulse-541));
  `tests/test_nmap_pulse_corpus.py` fails while the recorded sha256 and the shipped
  files differ.

### Binary negotiation probes (GenDec binary sandbox API)

The `shapo_smb_signing`, `shapo_smb1` and
`shapo_rdp_negotiation` require the engine's `probe_send_hex` API. Their
requests preserve bytes above 0x7f and contain only protocol negotiation,
without credentials, authentication attempts or exploit payloads. They use the
sandbox's existing target/port permission checks and 1500 ms per-call deadline.
Malformed, truncated, unexpected or failed replies raise script errors rather
than claiming that the endpoint was checked and clean.

`shapo_smb_signing` offers SMB 2.0.2 and 2.1 and checks the selected response's
SecurityMode. A response without the required-signing bit produces a MEDIUM
finding. This does not establish relay exploitability. `shapo_smb1` offers only
NT LM 0.12 and reports MEDIUM only when that SMB1 dialect is explicitly
selected. These plugins cover direct SMB on TCP; NetBIOS session negotiation
on port 139 remains exposure-only. Neither probe enumerates every dialect.

`shapo_smb_protocols` adds single-dialect SMB1/SMB2 offers and RFC1002
wildcard session setup on 139. `shapo_ms17_010` separately performs anonymous
SMB1 IPC$/FID0 PeekNamedPipe and records only the positive status hypothesis.
Denied/non-indicator responses remain UNKNOWN with assessment errors. Isolated
Samba 4.17.12 checks exercised 445/139 and signing optional/mandatory; its
INVALID_HANDLE response was unknown, not a patched verdict.

`shapo_rdp_negotiation` tests standard RDP negotiation. The native
`shapo_rdp_ntlm_info` helper proceeds through X.224/TLS/CredSSP only to an NTLM
type2 challenge; host/domain/build fields are advertised and unauthenticated.
It sends no type3, credentials or desktop-session messages. Full encryption
strength, login and password-policy assessment remain unimplemented.

`shapo_vnc_security` reads RFB3.3/3.7/3.8 security advertisements and stops before
selection/ClientInit. None is a conditional security finding, not proof of
an unauthenticated desktop session. RDP/VNC dialogue tests are synthetic
loopback fixtures; they are not native Windows or VNC fleet acceptance.

`shapo_snmp_info` performs one SNMPv2c GET with community `public`, requesting
only `sysDescr.0` and `sysName.0`. No community guessing or SET is performed.
It runs only when the endpoint transport is UDP. BER lengths, request ID,
community, response type, exact OIDs and container boundaries are checked;
exception values and malformed replies are errors, not empty clean results.
Its INFO observation retains raw values as bounded hex evidence. The adapter
keeps it as an informational plugin record (the report maps INFO to unknown),
not an assertion that a vulnerability was detected. Asset-name enrichment is not implemented by this
plugin. Standalone acceptance uses `pulse plugin run ... --protocol udp`;
the default is TCP, and an invalid or combined transport is rejected.

`shapo_ssh_hostkey` observes an Ed25519 host-key SHA256 fingerprint through
one scoped, bounded connection: SSH2 identification, curve25519-sha256 key
exchange, then verification of the server's Ed25519 exchange signature. No
password, authentication request or session channel is sent. The signature
proves possession on this connection; known-host trust and endpoint identity
are not established. Other key-exchange/host-key algorithms are UNKNOWN errors,
not negative evidence. The adapter retains the INFO observation as an informational plugin record
(the report maps INFO to unknown), not a vulnerability assertion. Its exchange encoding follows RFC 8731 section 3.1:
X25519's returned bytes are interpreted in network byte order for SSH mpint.

Transport provenance: native Pulse scan/standalone plugin results carry the
observed `tcp`/`udp` transport through parsing and report rows. Historical plugin
records lacking transport retain their TCP default; explicitly unknown
transport stays unknown. The production Shapoclyack adapter currently scans
TCP endpoints only. SNMP acceptance is therefore a standalone/native UDP scan
path, not newly enabled production UDP enrichment. Its UDP observations cannot
be closed by a TCP completion receipt on the same host, port and plugin hash:
verification remains inconclusive until an actual UDP completion contract is
implemented.
