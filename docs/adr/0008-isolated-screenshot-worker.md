# ADR 0008: Isolated screenshot worker

| | |
|---|---|
| **Status** | **Accepted** — user, 2026-11-12 (implementation requested) |
| **Date** | 2026-11-12 |
| **Related** | [P4.4](../../ROADMAP.md), [configuration.md](../configuration.md), [k8s-hardening.md](../k8s-hardening.md) |

The sections below are the implementation contract, not a menu of options.
Capture returns only through the worker described here.

## Context

Web screenshot capture was withdrawn in #367. Published scanner and all-in-one
images must not contain Playwright or Chromium, and installing a browser inside
the scanner pod is not a supported deployment. Historical artifacts remain:
`screenshots.json`, operator-only PNG downloads, and the screenshot retention
reaper.

Phase 9.3 / P4.4 requires capture again, but only from an isolated browser
runtime.

## Decision

Capture returns as an opt-in stage that delegates every navigation to a
separate screenshot-worker process. The scanner image stays browser-free.

### Worker

- New image `Dockerfile.screenshot-worker`, published as
  `ghcr.io/onixus/shapoclyack-screenshot-worker`. It is the only image that
  installs Playwright's Chromium.
- Process: `python -m scanner.screenshot_worker`. Loopback HTTP only.
- `POST /capture` JSON body:

```json
{"url": "https://203.0.113.10/", "timeout_seconds": 15, "verify_tls": false}
```

- Success `200`:

```json
{"png_base64": "<standard base64, no newlines>", "redacted_fields": 2}
```

  `png_base64` decodes to a non-empty PNG (`\\x89PNG` magic). `redacted_fields`
  is a non-negative int.
- Failure `200` with `{"error": "capture_failed"}` for navigation, timeout, or
  an empty page. Never include exception text, response bodies, or cookies.
- `GET /healthz` returns `200` `{"status": "ok"}` when the browser can launch.
- Bind `127.0.0.1` by default. `SCREENSHOT_WORKER_BIND=0.0.0.0` is for the
  container, which has no other listeners.
- No shared volume with the scanner. The worker returns pixels; it does not
  write the run directory.
- Chromium flags: headless, no sandbox only inside the container's own
  seccomp/user namespace story documented in k8s (the pod is non-root and
  drops all capabilities). Do not add raw-socket capabilities.
- Viewport 1280×720. `full_page` is false. Wait until `domcontentloaded`.
- Before `page.screenshot`, run the existing redaction script from
  `scanner/pipeline/screenshots.py` (`REDACT_SELECTOR` / `REDACT_SCRIPT`).
  Clear matching input values. Unredacted pixels are never returned.
- Ignore HTTPS errors only when `verify_tls` is false.
- One capture at a time per request; the scanner's semaphore is the concurrency
  cap. The worker may run a small thread pool but must not browse a URL the
  scanner did not send.
- Reject URLs that are not `http` or `https`, or that carry userinfo.
- Every capture uses a mandatory per-capture proxy on `127.0.0.1` with a
  fresh password (`scanner/screenshot_proxy.py`). Chromium is launched only
  after the proxy binds, and only with that proxy. If the proxy fails to
  bind, the capture is `capture_failed` and Chromium is not started. The
  proxy closes when the capture ends.
- The proxy is what dials. It resolves DNS itself and connects to an address
  it has already classified. A hostname check in the browser is not a pin: a
  name can pass an earlier lookup with a public answer and still be refused
  when the connect lookup returns link-local or metadata. Any forbidden
  address in the answer set rejects the connection, including a public answer
  mixed with metadata.
- The browser keeps the original Host header. For TLS the proxy tunnels
  (`CONNECT`) and does not terminate TLS, so the original SNI is unchanged.
- `page.route` checks every request, including subresources (image, script,
  stylesheet, fetch, iframe). The main document stays on the approved
  host:port (scheme may flip http↔https only when the numeric port is
  unchanged; default 80 vs 443 counts as a change). A redirect that leaves
  that host:port is `capture_failed`. A subresource may stay on that
  host:port, including an RFC1918 scan target, or go to a public address. A
  cross-host hostname is allowed through to the proxy, which is what resolves
  it. Loopback, link-local, unspecified, multicast, and the known metadata
  addresses are refused, including IPv4-mapped and NAT64 forms.
- Chromium is launched with QUIC, WebRTC, and DNS prefetch disabled
  (`--disable-quic`, `--disable-webrtc`, `--dns-prefetch-disable`, and
  `WebRTC` / `DnsOverHttps` / `PrefetchPrivacyChanges`). Those paths can
  leave an HTTP proxy.
- The unit suite does not launch Chromium. It drives the proxy and the worker
  with fakes. A passing unit run is not a browser integration run.
- Authenticate `POST /capture` with `OCTO_SCREENSHOT_WORKER_TOKEN` (`Authorization: Bearer …` or `X-Screenshot-Token`). `GET /healthz` stays open for probes. An empty token refuses every capture (fail closed). Wire the same Secret (`shapoclyack-screenshot-worker` key `token`) into the worker and the scanner clients; the base ships an empty placeholder so screenshots can stay disabled without minting a value.

### Scanner stage

`scanner/pipeline/screenshots.py` stays the stage. It still selects candidates
with `_candidate_endpoints` (already-open web ports only; no new scan, no extra
GET). It still writes `screenshots/<sha256>.png` and `screenshots.json`.

When `screenshots.enabled` is false, the stage writes
`skipped_reason: screenshots.disabled` and does not call the worker.

When enabled, the capture function is an HTTP client of
`SCREENSHOT_WORKER_URL` (default `http://127.0.0.1:8077`) and sends
`OCTO_SCREENSHOT_WORKER_TOKEN` as a Bearer token on `/capture`. A missing or
unreachable worker writes `skipped_reason: worker.unavailable` and no pixels.
A per-URL failure stays `error: capture_failed` on that finding and does not
fail the scan. Empty PNG is `error: empty_capture`.

`SCREENSHOT_WORKER_URL` empty means "no worker configured" and is the same skip
as unreachable. The stage must not import or launch Playwright.

The injected `capture` callable in tests remains the seam. Production capture
talks to the worker.

### Kubernetes

New base component `k8s/shapoclyack/base/screenshot-worker/`:

- Deployment, 1 replica, port 8077, non-root, read-only root, drop ALL
  capabilities, no NET_RAW/NET_ADMIN, `/tmp` emptyDir for the browser profile.
- Service `shapoclyack-screenshot-worker` in `network-scan`.
- NetworkPolicy `shapoclyack-screenshot-worker-ingress`: ingress on TCP 8077
  from namespace `network-scan-executor` (a podSelector cannot cross
  namespaces) and from the local-scan Job labels in `network-scan`. Egress is
  defense in depth for the proxy, not a replacement and not a substitute for
  the datastores' own ingress policies. It allows DNS (UDP/TCP 53 to pods in
  any namespace, plus NodeLocal DNSCache `169.254.20.10`) and TCP to scan
  targets. `ipBlock.except` drops `0.0.0.0/8`, IPv4 link-local
  `169.254.0.0/16`, Alibaba IMDS `100.100.100.200/32`, Azure wire server
  `168.63.129.16/32`, IPv6 unspecified
  `::/128`, IPv6 link-local `fe80::/10`, and AWS IPv6 IMDS `fd00:ec2::254/128`
  from those wide rules only. RFC1918, the rest of CGNAT, and IPv6 ULA stay
  open because private scan targets are required; those ranges overlap
  cluster CIDRs, so the policy does not isolate the worker from in-cluster
  services. Loopback is not carved out: the proxy binds `127.0.0.1`, and
  NetworkPolicy does not see `lo` consistently (a CNI that did would
  black-hole the proxy). `except` is not a global deny and is not honored the
  same way on every CNI. An IPv4-only CNI may ignore the `::/0` rule. A CNI
  that ignores NetworkPolicy enforces none of it. The Helm chart copies this
  spec and renders it only when the worker and `networkPolicy` are both
  enabled; the worker stays off by default.
- Executor env `SCREENSHOT_WORKER_URL=http://shapoclyack-screenshot-worker.network-scan.svc:8077`.
- Local-scan Job gets the same env, pointing at the in-cluster Service.
- Do not add the worker container to the scanner StatefulSet.
- Image tag in manifests: `shapoclyack-0.49-screenshot-worker` until a
  publish pins `name:tag@sha256`. The component is not in the default apply.
  `imagePullPolicy: IfNotPresent`.

### Configuration

- `screenshots.enabled` is an editable bool again (`EDITABLE_PATHS`,
  `_STATIC_SPEC`). Remove it from `_WITHDRAWN_PATHS` and from the #367
  rejection hint.
- System status `scan_config.stages.screenshots` reports the effective bool.
- Overlay: an overlay may set `screenshots.enabled`, but
  `out["screenshots"]["enabled"] = overlay and host` stays. A sensor whose
  own file has the stage off cannot be turned on remotely.
- Default remains `enabled: false` in `scanner/config/default.yaml` and
  `k8s/shapoclyack/base/config/k8s.yaml`.
- Console configurator already renders `*.enabled` as a toggle once the path
  is editable. Label copy, if any special case exists, must say the stage
  needs the isolated worker and does not install a browser on the scanner.

### API and console

- `GET /api/runs/{id}/screenshots` and operator-only PNG download stay as they
  are. Do not weaken viewer denial.
- Restore the Screenshots tab on the run view for operator-or-higher
  (`canOperate`). Viewers do not see the tab and do not call the endpoint.
- A `tab=screenshots` link opens that tab for an operator and Findings for a
  viewer.
- Panel copy stays honest: redaction covers obvious form fields only; PNGs
  can still hold personal data; retention deletes pixels.

### Honesty

- Do not claim capture works in published scanner images. It works when the
  worker Deployment is running and the stage is enabled.
- Do not mark ROADMAP 9.3 / P4.4 Done until the worker, stage client, k8s
  manifests, config toggle, console tab, and tests exist. Wording: capture
  is supported only through the isolated worker; scanner images still ship
  no browser.

## Non-goals

- No new port scan, no scope expansion, no change to retention windows.
- No Playwright dependency in `requirements.txt` of the scanner/API images.
  The worker image installs it.
- No screenshot of arbitrary operator-typed URLs. Only already-open web ports
  from the run.
