# Web interface

The Next.js 14 interface is built as a static export and served by FastAPI in the all-in-one and API images.

This guide documents **current UI behavior**. Planned VM/Exposure Management screens are tracked separately in [ui-ux-redesign-roadmap.md](ui-ux-redesign-roadmap.md).

## Demo screenshot hygiene

Promotion and documentation screenshots must come from a synthetic or explicitly
authorized lab tenant. For the canonical four-frame remediation story and the
exact fields that should remain visible, use
[Closed-loop remediation demo → Visual demo capture plan](demo-remediation-loop.md#visual-demo-capture-plan).

Do not manufacture UI states for documentation. In particular, a screenshot
claiming a verified closure should show the real finding state/event data produced
by a completed verification run.

The frames in [Interface screenshots](#interface-screenshots) were taken from an
authorized lab tenant at 1440×1200. Hostnames, addresses, run ids and asset ids
in those files are rewritten to `*.example.test`, the RFC 5737 documentation
ranges and `asset-demo-*` before the PNG is written. Counts, severity and
lifecycle state stay as the console showed them.

## Tenant context

The console has a global tenant switcher for users with more than one allowed tenant. The selected tenant is attached to tenant-scoped API requests and changing it clears cached query data so one customer's data is not reused in another tenant view.

Platform administrators can retain fleet-wide views where the API contract permits them; normal tenant members only see tenants granted by server-side membership rules. Client-side hiding is not an authorization boundary. See [API and RBAC](api-and-rbac.md) for the authoritative tenant model.

## Language and theme

The console ships **English** and **dark** as the defaults. The header and the login screen expose a theme menu (dark, light, or match the system) and an EN/RU language menu. The theme is stored as `apex.theme` (`dark`, `light`, or `system`). A stored `shapoclyack.theme` value of `light` or `dark` is copied to `apex.theme` once. The locale stays in `shapoclyack.locale`. Both are applied before first paint so the page does not flash the other theme. `system` follows the operating system and updates while the console is open.

Russian covers chrome: navigation, page titles, table headers, status badges, login, and empty/loading copy. Scan identifiers, CVE IDs, hostnames and API error strings stay as the backend sent them. Status values (`OPEN`, `critical`, `breached`) are translated at the badge, not in the stored finding.

Surfaces use APEX tokens, so the light theme is not a remap of slate utilities. The accent is `primary`. UI text is Inter and monospace is JetBrains Mono, both served from the build. Default remains dark, which is the theme of the first capture in each pair below.

## Interface screenshots

Regenerate the whole set after a material UI change. Sign in to a current build,
set `apex.theme` to `dark` and then `light`, and capture these routes at
1440×1200 without browser chrome. Replace real names and addresses before
committing the files. See [Demo screenshot hygiene](#demo-screenshot-hygiene).

### Sign in

![Sign in, dark](images/ui-login-dark.png)

![Sign in, light](images/ui-login-light.png)

### Risk overview

![Risk overview, dark](images/ui-dashboard-dark.png)

![Risk overview, light](images/ui-dashboard-light.png)

### Vulnerabilities

![Vulnerabilities, dark](images/ui-vulnerabilities-dark.png)

![Vulnerabilities, light](images/ui-vulnerabilities-light.png)

### Assets

![Assets, dark](images/ui-assets-dark.png)

![Assets, light](images/ui-assets-light.png)

### Usage

![Usage, dark](images/ui-usage-dark.png)

![Usage, light](images/ui-usage-light.png)

### Remediation

![Remediation, dark](images/ui-remediation-dark.png)

![Remediation, light](images/ui-remediation-light.png)

## Current surfaces

| Route | Purpose | Minimum role |
|---|---|---|
| `/login` | Create a user session | Public |
| `/` | Risk Overview: estate NIST verdict, SLA, unassigned work, unowned assets | Viewer |
| `/vulnerabilities` | Vulnerability Center: tracked findings, lifecycle, owner, SLA | Viewer |
| `/vulnerabilities/view?vulnId=…` | Finding detail, transitions, assignment, comments, ticket link, risk acceptance, audit trail | Viewer; operator to move/assign/comment/link; admin to accept risk |
| `/campaigns`, `/campaigns?id=…` | Remediation campaigns: frozen sets of findings with owner, target date, per-category progress, verification and history | Viewer; operator to create/edit/verify |
| `/remediation` | Remediation Kanban — detection to verified closure | Viewer; operator to move/assign/comment/link |
| `/assets` | Asset inventory: owner, service, exposure, open tracked risk | Viewer |
| `/assets/view?assetId=…` | Asset-centric security view: required actions, tracked findings, software, scan evidence, history | Viewer; operator for permitted edits |
| `/exposure` | Operator-declared exposure inventory (not a scan measurement) | Viewer |
| `/threats` | Open tracked findings on CISA KEV | Viewer |
| `/tenants` | MSSP customer posture comparison, provisioning, and per-tenant scan-scope approval | Operator; admin to create and to approve scope |
| `/attack-surface` | One scan's hostname → IP → port → service graph (not an attack path) | Viewer |
| `/org-profile` | Organization Profile: domain attribution, related domains and the control matrix of one run (newest by default, `?runId=` pins one) | Viewer; operator to promote or withdraw a related domain |
| `/geo` | World map of a run's hosts by GeoIP position, coloured by worst finding | Viewer |
| `/endpoints` | Endpoint (Agent/Lariska) device/software inventory, CVE matches and the patch-gap panel | Viewer |
| `/scans` | Scan operations across both surfaces: KPIs, launcher, job list with cancel (including a scan already running — see below) and per-job record, recent runs. `/jobs` redirects here | Operator |
| `/scans/external` | External scans: internet-facing launcher (domains, public ranges, org profile, wordlists) and the jobs/runs classified `external` | Operator |
| `/scans/internal` | Internal scans: private-range launcher, sensor/endpoint context and the jobs/runs classified `internal` | Operator |
| `/runs` | Tenant-scoped run history, filterable by surface (`?surface=external|internal|mixed|unknown`) | Viewer |
| `/runs/view?runId=…` | Findings, entities, diff, artifacts, contextual score and risk explanation | Viewer |
| `/reports` | Report and artifact discovery, plus the report factory panel (branding, templates, schedules, on-demand generation) | Viewer; operator to generate, admin for branding and delivery schedules |
| `/compliance` | PCI DSS 4.0 / CIS v8 / ISO 27001 / ФСТЭК № 117, 21, 239 / ГОСТ Р 57580.1 control status for the selected tenant, with per-control evidence | Viewer |
| `/adoption` | Whether the platform produces outcomes: closures in a window, share confirmed by a scan, SLA adherence, median time to fix, owner and context coverage, closed-and-verified per analyst, time to first value, overlay age; plus **Noise** (false-positive verdicts, suppressions in force and lapsed, overrides, noisiest detectors and observers) and **Coverage** (scanned share, vulnerability-assessed share, and how many approved ranges a scan has reached) | Viewer |
| `/usage` | Usage against quota for the selected tenant, 12-month scan volume, and — for a platform admin — every tenant's consumption plus the quota editor | Viewer; admin for the cross-tenant table and quota edits |
| `/schedules` | Tenant-scoped recurring scan schedules, with the tenant's maintenance calendar and change freeze above them | Operator; admin to freeze or thaw |
| `/wordlists` | Tenant-uploaded subdomain/bucket wordlists | Operator |
| `/users` | Users & access: accounts and roles, tenant membership, sensor provisioning-key revocation, sign-in audit; every role gets **My account** (own password) | Admin; any role for own password |
| `/access` | Roles & members of the selected tenant: the roles it defined for itself (create, edit, rename, delete with reassignment) and its members (grant, change, revoke) | `tenant.member.read` to read, `tenant.member.manage` to change — the tenant's admin, the platform admin, or a tenant role holding them |
| `/audit` | Administrative audit trail: what was changed, by whom, with the value before and after; filters and CSV/NDJSON export | `audit.read` in the tenant — its admin or its auditor |
| `/retention` | Data retention for the selected tenant: every category's platform default, bounds, override and window in force; the legal-hold banner; for a platform admin, placing and releasing a hold and the personal-data requests (export, erasure) for console accounts ([data-retention.md](data-retention.md)) | `tenant.retention.read` to read — the tenant's admin or auditor; `tenant.retention.manage` to edit; platform admin for the hold and the requests |
| `/integrations` | Outbound webhooks and ticket-system transports (Jira, ServiceNow, DefectDojo, GitHub, GitLab): subscriptions, test, secret rotation, delivery log with retry | Operator to read; admin to change |
| `/service-tokens` | Non-interactive API credentials for the selected tenant | `tenant.credential.manage` — the tenant's admin or a token-admin |
| `/agents` | **Sensors** — the fleet of sensors (API resource `agents`, `agent_kind = scanner`): live health tiles, a sensor drawer, the SSH deploy dialog and on-request provisioning keys (the page is labelled "Sensors"; the route stays `/agents`) | Operator; `tenant.credential.manage` alone (a `token-admin`) gets the tiles and the **Deploy Sensor** dialog without the fleet list |
| `/security` | Your own second factor: enrol an authenticator, keep the recovery codes, turn it off | Any role, for the signed-in account only |
| `/system` | Versions, dependencies, stages, runtime, retention state, safe config (Nmap is neither probed nor listed since #548; the speed-profile panel shows the service-probe backend, always `pulse`, and the configurator offers no timing select or shadow toggle: [Migrating off Nmap](nmap-migration.md)). The configurator also edits the Pulse plugin directory and git repositories ([below](#pulse-plugin-repositories)) | Viewer; the config panel needs `config.read` and edits need platform admin. A viewer also sees the tenant/sensor counters as `—`: they span every tenant on the installation ([#318](https://github.com/onixus/Shapoclyack/issues/318)) |

## Application shell

The sidebar is grouped, not flat: **Overview**, **Risk work** (vulnerabilities,
compliance), **Inventory** (assets, devices), **Scanning** (scans, runs, the AI
operator, schedules, sensors, wordlists, reports), **Program** (outcomes,
quotas), and **Administration**. A second view of the same question is a tab,
not another item: the vulnerability board, campaigns and KEV sit on
Vulnerabilities; operator-declared internet exposure sits on Assets; a run's
graph, organisation profile and map sit on that run. External and internal
launch stay as the two buttons above the menu and open `/scans/external` and
`/scans/internal`. Own MFA is in the account menu, at `/security`, not in the
sidebar. The journal, retention and tokens are shown only with the permission
the API already requires. Groups collapse and remember it per browser
(`shapoclyack.nav.collapsed`); a collapsed group still shows the current page.
Entries below the signed-in role are hidden — presentation only, the API
enforces every request (`src/lib/config/nav.ts`). Panels gated on a *named*
permission rather than on the role read it from `GET /api/auth/me`'s
`permissions` (`holdsPermission` in `src/lib/auth-store.ts`), and fall back to
the role when talking to an API older than #318 so an upgrade in two steps does
not empty a page.

The header carries **Search & jump** (`Ctrl`/`⌘` + `K`): pages the role may
see, "start an external / internal scan", and typed ids — a run id opens the
run report, a 12-hex job id opens that job's record on `/scans`, a
`vuln_…` / `asset_…` id opens the detail page, anything else becomes a search
on the Vulnerability Center or the asset inventory (`?q=`). For operators the
header also shows the live count of running and queued jobs (from
`GET /api/jobs/summary`, one grouped count every 15 s) and sensors online
(`GET /api/agents/summary`), in place of the former decorative "Live System"
pill. The sidebar footer shows the API version and the execution mode (local /
agent — the latter meaning jobs are handed to sensors, `job_execution_mode`)
from `GET /api/system`.

### Sessions

**Sign out** ends the session on the server as well as in the browser
([#314](https://github.com/onixus/Shapoclyack/issues/314)): it calls
`POST /api/auth/logout`, which denylists that token's `jti` until it expires,
and then forgets the token locally whether or not the API answered. Before
this, "sign out" only meant "forget it in this browser", so a token copied out
of `localStorage` kept working.

A sign-out the server did not confirm is said out loud rather than swallowed.
A `401` or `403` is a session that was already gone; anything else — a `5xx`, a
dropped connection, or the `400` a token minted before #314 gets for having no
`jti` — is retried as `POST /api/auth/sessions/revoke-all`, which needs no
`jti`. Only if that fails too does the console warn that the session may still
be active on the server, and point at **End all sessions**.

**End all sessions** in the account menu is the same route as an explicit
action: it ends every session of the account on every device, this browser
included, and lands on the login form. Unlike sign-out it keeps the local token
when the server refuses, because in that case nothing was ended.

**Silent refresh.** The access token lives fifteen minutes
(`OCTO_ACCESS_TOKEN_EXPIRE_MINUTES`); the console renews it through
`POST /api/auth/refresh` from an httpOnly cookie it cannot read, so a signed-in
user who keeps working is not sent to the login form until the sign-in's
absolute end (`OCTO_JWT_EXPIRE_MINUTES`, eight hours). It renews in two places:
ahead of expiry, on the banner's fifteen-second tick, once the token is inside
its last five minutes (or the second half of its life, if that is shorter); and
on a `401`, where the request is replayed once with the new token.

Both only for a user who has touched the console — pointer, key, wheel or touch
— **since the current token was minted**, which is what keeps the idle timeout
meaningful: a dashboard left open polls the API every few seconds, and if that
alone renewed the session nobody would ever be timed out. A page load counts as
activity, so reopening the console within the idle window picks the session up
where it was. Refreshes are serialised — one in flight per tab, and one at a
time across tabs through a Web Lock, with a tab that waited taking the token
the other one got — because the API treats a refresh token presented twice as
stolen and ends the session (`src/lib/api.ts`). `navigator.locks` exists only in
a secure context, so on a dev stand served over plain http the console falls
back to a lock in `localStorage`. That one is best-effort — storage writes are
not atomic across tabs — and two tabs refreshing in the same few milliseconds
can still sign the user out; over https the Web Lock closes it.

The access token itself also stays in `localStorage` (`shapoclyack_access_token`).
Nothing else mirrors it. A tab that lost the lock reads the token the winner
just wrote, because calling `/api/auth/refresh` a second time spends a cookie
the server has already rotated and ends the session. Moving the token to memory
and passing it on a `BroadcastChannel` would miss a throttled or discarded tab
and cause that second refresh, so this console does not. Residual risk: script
that runs on the console origin can read the key until the access token expires
(`OCTO_ACCESS_TOKEN_EXPIRE_MINUTES`, fifteen minutes) or the user signs out.
The refresh cookie stays `HttpOnly`.

A refresh that fails without being refused (a `503`, a `5xx`, no network) is
not retried until the `Retry-After` it came with, or fifteen seconds, has
passed — an API that is down is not met with a refresh per render.

**Sign out** works after the access token has expired: the refresh cookie is
the credential that outlives it, and the API ends its session from the cookie
alone.

When the user has been idle, the banner above the header says how long is left
and offers **Stay signed in**, which renews the session if the server still
allows it. The countdown is read from the token's own `exp`
(`src/lib/session.ts`) and decides nothing — the API verifies signature,
account, generation, denylist and session on every request, and enforces the
idle timeout itself. Once the token has actually expired the banner stays and
turns red — "your session has ended" — instead of disappearing at zero; its
**Sign in again** still tries a refresh first (the session behind an expired
access token may be inside the idle window) and goes to `/login` only when that
is refused. A refused refresh anywhere is the hard redirect to `/login` that
`src/lib/api.ts` has always done on a `401`.

Changing your own password on **My account** ends every session of the account,
this one included, so the console lands on the login form.

### Two-factor authentication

`/security` manages the signed-in account's own second factor
([#315](https://github.com/onixus/Shapoclyack/issues/315)) — reachable from the
account menu and from the **Security** entry in the sidebar's administration
group, which every role sees because every account has one of these pages.

Enrolment asks for the account's password alongside the first code — enrolling
a factor has to cost what removing one does, or a stolen session could put its
own authenticator on the account. The field is hidden for an account that has
none (SSO-provisioned), which `MfaStatus.password_required` reports.

Enrolment shows the `otpauth://` link and the base32 secret **as text**, side by
side with a copy button. There is deliberately no QR image: drawing one would
mean either a new dependency or posting every administrator's TOTP seed to an
external chart service, and every authenticator worth using accepts a pasted
link or a typed secret. Confirming a code returns the ten recovery codes, which
are shown once, in the component's own state — never in the query cache, never
in a toast, never in `localStorage` — because that is exactly how long the API
has them in readable form.

Turning it off asks for the password **and** a live factor in one field: six
digits are sent as `code`, anything else as `recovery_code`, so nobody has to
tell the form which kind of thing they are holding.

Logging in as an enrolled account is two steps, and so is signing in with SSO:
the callback puts `mfa_token` in the redirect fragment where the session would
have been, and `/login` shows the same code step. The password form is replaced
by that code step; the challenge token lives in the page's state and never reaches
the token slot the rest of the console reads from, so walking away at the code
prompt leaves a browser that is signed out rather than half signed in. **Use a
recovery code instead** switches the field, and **Start again** drops the
challenge rather than reusing it.

When the MFA policy covers your account — `OCTO_MFA_REQUIRED_ROLES` names
your global role, or you hold a permission of `OCTO_MFA_REQUIRED_PERMISSIONS`
in any tenant (#504) — and you have not enrolled, the API confines the session
to the enrolment flow. The console never decides this from `user.role`: it
reads `mfa_required`/`mfa_pending` from `/api/auth/me`, and `/security`
says *why* from the API's `required_because` — "role admin in tenant acme:
tenant.credential.manage, tenant.member.manage", or "your account role admin"
— instead of naming the global role, which for a tenant admin with a global
`viewer` role used to be the wrong answer. A membership granted while you are
signed in can confine the session you already have on its next request; the
console recognises that `403` and re-reads `/api/auth/me` once for the burst
of refusals it arrives in, so the banner appears without a reload rather than
after a page of error panels. An amber banner above the header
says so and offers the one route that works; the login form sends such a session
straight to `/security` rather than to a dashboard of 403s. Confirming the
enrolment re-reads `/api/auth/me`, so the banner and the confinement lift on the
token already in the browser — no sign-out in the middle. The banner hides
itself on `/security` — standing over the form telling somebody to open the form
is noise.

When an operation needs a fresher second factor than the session has, the API's
403 raises a code dialog anywhere in the console — the axios interceptor in
`src/lib/api.ts` recognises that one 403 and nothing else, so an ordinary "your
role does not reach this" is still just a toast. The refused request is not
replayed: the dialog says to repeat the action, because a `POST` nobody saw
succeed is not a thing to repeat silently. That covers the whole step-up set,
which is wider than the credential screens — creating an account, resetting a
password, changing a role, setting a verified address, resetting somebody's
MFA, replacing a scan scope, granting, changing or revoking a membership and
creating, editing or deleting a tenant role on **Roles & members** (#504),
disabling, deleting or signing out an account, approving, rejecting or revoking
a risk acceptance, setting the endpoint agent policy or uploading/removing a
build, and both actions of the **Deploy Agent** dialog on the sensors page —
**Generate key** and the SSH push. The dialog offers **Generate key** to
whoever holds `tenant.credential.manage`, which is now also what the API asks
for (#504); the SSH push and **Read from host** additionally need the tenant
`admin` rank, so a `token-admin` sees the push disabled with the same notice
an operator gets instead of a `403`.

#### Security keys and passkeys

Below the authenticator panel, `/security` lists the account's **security keys
and passkeys** and adds or removes them (#315). The section is not rendered at
all on an installation with no WebAuthn relying party
(`MfaStatus.webauthn_available`), and until the authenticator app is enrolled
it says a key is added on top of one and offers no button. Each key shows its
name, whether it is a synced passkey or bound to one device, when it was added
and when it was last used; nothing about the key material is fetched.

**Add a security key** fetches creation options, runs the browser's own prompt
(`navigator.credentials.create`) and posts the result. The conversion between
the API's base64url JSON and the browser's ArrayBuffers lives in
`src/lib/webauthn.ts` — no helper library, no key material that the browser did
not produce. Adding a key needs a recent verification, so a stale session gets
the step-up dialog from the API's 403 and presses the button again afterwards,
as everywhere else. **Remove** is behind the same step-up.

At the login code step, **Use a security key** asks for a challenge bound to
that login's token and signs it; the step-up dialog has the same button. Both
appear only when the browser exposes WebAuthn (an `https` page or
`localhost`); whether the account actually holds a key is the server's answer,
shown as the error line if not. A prompt the user cancels or lets time out (the browser's
`NotAllowedError`) is said in the console's own words rather than the browser's
English. A refused key or code on a step-up is a `403` from the API, so it
stays in the dialog as an error instead of signing the console out.

When the phishing-resistant policy covers your account (by global role, or by
`OCTO_MFA_PHISHING_RESISTANT_PERMISSIONS` in any tenant) and the session was
verified with a code — the keys panel lists which sources ask for a key — the API confines it like an unfinished enrolment
(`phishing_resistant_pending` on `/api/auth/me`). The same amber banner says so
in its own words and sends you to `/security`; once a key is registered, **Verify
with your key now** re-proves the session with it, and the confinement lifts
on the new token.

The login form also reads `local_login` from `GET /api/auth/sso` and says when
password sign-in is disabled or reserved for break-glass accounts. It still
renders the form under the notice: a break-glass operator has to be able to type
into it, and the API — not the console — is what refuses everyone else.

## Scan operations: external and internal

Every job and run carries a **surface** — `external` (domains, public address
space), `internal` (RFC 1918 / loopback / link-local / CGNAT / IPv6 ULA),
`mixed`, or none (started before the field existed, or on the server's
default input files). The server derives it from the targets at start time;
the surfaced launchers send it explicitly, and the explicit value wins
([api-and-rbac.md](api-and-rbac.md), "Scan surface"). The console never
renders an absent value as internal: it shows **Unclassified**.

`/scans/external` and `/scans/internal` share one page body
(`src/components/scans/scan-operations.tsx`):

- KPI row — running / queued (`/api/jobs/summary`, per surface), last
  completed run and success rate over the last 50 started jobs, and one
  surface-specific tile: open findings whose network exposure matches the
  surface (`by_network_exposure_open`; a scan launched from the external page
  declares its surface, and that declaration is exposure evidence — see
  [risk-scoring.md](risk-scoring.md)), sensors online (internal; `online/total`
  from `GET /api/agents/summary`), approved
  domains and promoted related domains (external, admin);
- the launcher, shaped by the surface: external leads with domains and offers
  `org_profile` and wordlists; internal leads with private ranges and hides
  both. A live hint classifies what was typed and warns when it contradicts
  the launcher; the confirm dialog names the surface, intent and mode. The
  request carries an `Idempotency-Key` that changes with the form's content,
  so a retry of the same form after a timeout replays instead of queueing
  twice, while an edited form is a new request (the API also compares a
  digest of the body and answers 409 when a key is reused for a different
  scan);
- **Everything in scope** in the launcher's header, and **From scope** beside
  the domains and the ranges field, fill the targets from the tenant's
  approved scan scope (`GET /api/jobs/scope-targets`, read at every click).
  Ranges follow the page — the external launcher takes public ones, the
  internal launcher private ones, `/scans` all of them — and "everything" on
  the internal page leaves the domains field alone, since a name is external
  evidence; its own button still fills it. A note under the header says what
  was filled, how many ranges belong on the other page, and which entries were
  left out and why (a wildcard or `/0`, or wholly denied). Nothing to fill
  leaves what was typed in place;
- when jobs are handed to sensors (`job_execution_mode = agent`), an **Agent
  group** selector beside the speed profile, listing the tenant's sensor groups
  (`GET /api/agent-groups`) with "any agent of this tenant" as the default. It
  is hidden entirely when scans run locally, or when the tenant has no groups,
  so an installation that never uses them sees the form it always saw. Picking
  a group with no sensor online replaces the hint with a warning that the scan
  will wait in the queue; the approved scope may also require a group for the
  typed targets, and the server then refuses a different one with a `403` that
  names both sides ([#361](https://github.com/onixus/Shapoclyack/issues/361));
- an amber **person-with-a-cross** marker beside the status of a queued job
  addressed to a sensor group that has no sensor online, with the group name in
  its tooltip; the drawer carries the same thing as an **Agent group** row
  ("any agent of this tenant" when the job is addressed to none). It is
  computed at read time, so it clears on the next refresh once a sensor of that
  group heartbeats ([#361](https://github.com/onixus/Shapoclyack/issues/361));
- the job table with a **Cancel** action on queued, claimed and running jobs
  ([#360](https://github.com/onixus/Shapoclyack/issues/360)). The confirm
  dialog says which stop is being asked for: a queued job is simply never
  handed out, while a running one has its sensor asked to put the scan down on
  its next heartbeat — that job shows as **cancelling** with an hourglass
  until the sensor confirms, and what the scan produced before it stopped is
  kept. Asking again for a job that is already `cancelling` changes nothing:
  the API answers the job as it stands rather than declaring a stop nobody has
  confirmed, which is why the button is hidden in that state and why a second
  tab clicking it is harmless. A scan running inside the API itself is refused
  with the API's reason in the error toast. The button needs the `scan.cancel`
  permission and nothing else — a `scan-operator`, or an on-call granted that
  permission alone, sees it, and the `/scans` pages open for them too. (The
  sidebar still lists those pages by the *global* role, so such an account
  reaches them by link rather than from the menu.) A **Priority** column
  ([#365](https://github.com/onixus/Shapoclyack/issues/365)) shows each job's
  place in its tenant's queue — `+20` highlighted, `0` plain, negative values
  dimmed — and on a queued job an up-down button opens a small dialog to move
  it. What the dialog accepts mirrors the API: without the permission,
  operator rank in the active tenant may only lower a job of its own
  (`requested_by` is the signed-in user), from `-100` up to where it stands
  now and never above 0 — somebody else's job, and one somebody raised, offer
  no button at all; `scan.priority.raise` **in the active tenant**
  (`holdsPermission(user, "scan.priority.raise", false)`, never the global
  role) opens the full `-100…100` on every queued job. An API older than #365 sends no
  `priority`, which reads as 0 with no permission to raise. There is
  also a per-job drawer: timeline and duration,
  attempts, exit code, error, intent summary, target counts, promoted domains
  admitted and dropped, wordlist, sensor, command line, links to the run and
  its findings. `/scans?job=<id>` opens the drawer directly.
  A finished job whose run was accepted but is not (all) visible yet gets a
  **Publication** section above the timeline
  ([#425](https://github.com/onixus/Shapoclyack/issues/425)) — one card per
  owed `run_publications` row, from `GET /api/jobs/{id}/publications`: state
  (*publishing*, *retrying*, *needs an operator*), attempts of the maximum,
  the last error, when the tree reached the store, the next attempt, and lease
  lapses when there were any. Under it, what is worth doing, from the reason
  the row died: requeue once the cause is fixed, **re-scan** when no replica
  can reach the extracted tree (a requeue would only walk it back), or discard
  when the run itself is readable and only its analytics message is lost. A
  pending row nobody has worked on for a while — on the HA overlay, a pod the
  autoscaler removed with the only copy of the tree — says so, with the time it
  will be declared dead, rather than looking like an ordinary retry for an
  hour. **Requeue** and **Discard** (with a confirmation) are shown on a dead
  row to a tenant admin or a platform admin, and are disabled with the reason
  while an attempt at the row is still running — the API refuses them then.
  The card also says until when the extracted tree is kept — a day from the
  upload's acceptance, not from the last attempt; past it a dead row that never
  reached the store is shown as needing a re-scan. The pod and the extracted
  tree's path appear for a platform admin only, in the reason as well. The
  section polls while a row is pending or held, and renders nothing for the
  ordinary job;
- recent runs on that surface, linking to `/runs?surface=`.

The dashboard's **Scan operations** block shows, per surface, the last run's
age (flagged after 30 days — an unobserved surface is not a clean one), what
is running, findings in that run, and a launch button; beside it the open
findings split by observed network exposure. `/schedules` has a surface
selector (or "derive from targets") and column; the Vulnerability Center has
a **Network exposure** filter (`?exposure=`). The Remediation card shows an
unknown exposure as `unknown`, no longer as `internal`.

## Risk Overview

`/` is the executive view of **current** cyber risk. It reads tracked findings
(`GET /api/vulnerabilities/summary`) and asset posture
(`GET /api/assets/summary`), not the last scan's `vulnerabilities.json`.

Headline tiles:

- **Estate risk** — the worst open NIST SP 800-30 `risk_level` (not an average:
  a hundred Lows must not cancel a Very High);
- open critical/high, SLA breaches, unassigned findings, assets without an
  owner.

"Top business risks" is the open tracked-finding list, worst `contextual_score`
first, with owner and SLA. Click-throughs land on the Vulnerability Center
(`?sla=breached`, `?unassigned=1`) or `/assets?unowned=1`.

Internet-facing exposure is **not** a number on this page. An operator can
mark an asset as internet-facing ([asset-context.md](asset-context.md));
whether the host is actually on the internet is still
[#171](https://github.com/onixus/Shapoclyack/issues/171). Drawing zero here
would read as "nothing is exposed".

The scan-activity chart is hosts/findings per recent **run** — volume, not
estate risk over time. Estate risk *over time* is the separate trend chart,
which reads persisted snapshots from `GET /api/vulnerabilities/risk-history`
(the most recent 30 by default) rather than recomputing history from the current findings
([#144](https://github.com/onixus/Shapoclyack/issues/144)). Snapshots only
exist from the moment they were recorded, so the chart is empty on a fresh
install and shows a gap for any period nothing was captured — an empty chart
means "not recorded", not "no risk".

## Remediation Board

`/remediation` is the operational workflow for tracked findings. Columns are
the lifecycle states (`OPEN → … → CLOSED`); drag a card onto a legal column,
or use the side panel to move, assign, comment, and link a ticket. Accepted
risk is a badge on the card, not a seventh column — the same rule as the
lifecycle model.

A comment is an audit event (`kind=comment`) and does not change state.
A ticket link (`ticket_system` / `ticket_key` / `ticket_url`) records where
the work lives in Jira, ServiceNow, SMAX or DefectDojo. The platform does
**not** create that ticket from this form: native create is a `transport` on a
webhook subscription (migration `0022`) — the queue opens the ticket over the
same validated wire as the event webhooks and then writes this link back.
Status flows the other way too, and since
[#347](https://github.com/onixus/Shapoclyack/issues/347) without anybody
clicking: a background poller reads each linked ticket on a per-subscription
cadence and reconciles the finding, while the **Sync** button on this panel is
the same reconciliation asked for now. A closure that came from the tracker is
recorded as `ticket_resolved` rather than as verified. When a link stops
working — a renamed key, a revoked token — the last failure is on the finding
as `ticket_sync_error`.

Verification is not a drag: the finding detail page has a **Verify** action that
dispatches a targeted re-scan and parks the card in `VERIFYING`. The card leaves
that column when the run comes back — closed and marked machine-verified if the
finding was not observed *and* the run shows every detector of it looked again,
back to `FIXING` if it was observed, and back to `FIXING` as **Verification
inconclusive** if it was not observed but the run could not have seen it (or
the run failed); to `CLOSED` as **Not reachable from the scanner (not
verified)** (`endpoint_unreachable`) when every connect to the port was
refused from the one vantage that observed the finding — never marked
machine-verified, since a `REJECT` rule in front of a listening port is
refused the same way. See
[vulnerability-lifecycle.md](vulnerability-lifecycle.md#verification-who-is-allowed-to-say-it-is-fixed).

Evidence on the board is the last observing run. File attachments are out of
scope. The closed column is a recent page, not the full history — the
Vulnerability Center list is the complete working set.

## Vulnerability Center

`/vulnerabilities` is the working set of **tracked** findings, not the last
scan's raw list. Each row is the persistent entity from
[vulnerability-lifecycle.md](vulnerability-lifecycle.md): the same
`(asset, CVE-or-script, port)` across runs, with an owner, a lifecycle state
and an SLA reading. Default view is everything not `CLOSED`, worst (contextual
score) first.

Header counts come from `GET /api/vulnerabilities/summary` so they agree with
the filtered table. Filters (`state`, severity, **source**, SLA, stale days,
search) are server-side. An asset's Vulnerabilities tab links here when that
asset has open tracked findings (`?assetId=`); `?source=` is a deep link too.

A **Source** badge distinguishes a network-scan finding from one the endpoint
software inventory produced. A software finding has no port by construction, so
its row shows the installed package and the version that closes it
(`curl 7.68.0-1ubuntu2.1 → 7.68.0-1ubuntu2.20`) where a scan finding shows
`port 443`.

### Problems / Instances (#579)

A switch above the counts changes the table, not the filters: **Instances** is
the findings list above, **Problems** groups the same filtered selection by a
typed key (normalised CVE, detector template, script; a finding with no known
identity is its own problem) and shows, per problem, instances and distinct
assets as two numbers, the *worst open* severity and score, CVSS and EPSS from the scoring overlay
(with its source and feed date; absent EPSS reads *unknown*), owners, SLA breaches and exposure with its basis
(declared / measured / inferred / unknown). The line above the table totals the
whole filtered selection on the server, not the loaded page. `?view=problems`
selects the view; **Show instances** drills down with `?problem=<key>` on the
same filters and, when the count differs from the row's, says how many findings
changed since the list was loaded.

Operators can tick problems (or findings) and **Create campaign…**: the dialog
previews the exact composition the server would freeze, shows how many findings
already sit in other campaigns, and sends the reviewed `composition_hash` with an
`Idempotency-Key`. `/campaigns` lists campaigns (owner, target date, per-category
progress bar); `/campaigns?id=…` shows the eight progress categories separately
(open, being fixed, awaiting verification, verified by a scan, accepted risk, false
positive, closed without verification, unavailable) — never one "fixed" number —
the members with their tickets and last verification result (partial coverage and
refused dispatches are spelled out), explicit add/exclude with a mandatory reason,
**Request verification** with a per-finding report, cancel/resume, and the history.
Viewers see all of it read-only; a cancelled campaign offers only **Resume**. See
[remediation-campaigns.md](remediation-campaigns.md).

### Saved views

Assets and Vulnerability Center share a personal "Saved views" bar. A refused
save says why: the 50-view limit, a name already used on that page, filters the
schema no longer accepts, or a view deleted elsewhere (the list refreshes and
the selection clears). Deep-link filters (`?severity=HIGH`) are normalised to
the canonical values, and unknown ones are dropped, so the current filters can
always be saved. The mobile navigation drawer closes on Escape, takes focus when
it opens and returns it to the menu button when it is dismissed (Escape, the
button, the overlay); following a navigation link moves focus to the main region
instead. Applying a saved view on the findings page also rewrites `?assetId=` in
the URL.

### Retro CVE matches

A third source, **retro match** (`?source=retro_match`), is a finding the retro
matcher inferred from a stored service fingerprint and the NVD CPE-range data,
not one a scan observed ([retro-cve-matching.md](retro-cve-matching.md)). Its
row carries a second badge with the matcher's confidence: **vendor advisory**
(the distribution's own advisory says the release is affected) or **NVD version
range** (the version is inside the NVD window and no distribution was visible
to check for a backport). The finding card adds a **Retro match evidence**
block — product and version (and the upstream version it was compared as), the
CPE key, the NVD affected range, the feed date and dataset version, and, when a
distribution was visible, its release, the advisory id and the fixed version —
so the claim can be checked by hand. The **Verify remediation** button is not
offered for these, for the same reason it is not offered for software findings:
the API refuses the dispatch, because a re-scan that does not know the CVE
would "verify" it by silence.

On the asset page, the **Services** table shows the package revision a listener
disclosed (`ubuntu 4ubuntu0.13`) as a muted line under `product version`; it is
kept apart from the version NVD ranges are compared with, and nothing is shown
for a listener that stated none.

Above the table, the **Retro CVE matching** card shows the active tenant's
queue from `GET /api/retro-match/status`: listeners stored, assessed, awaiting
re-check, possible-but-untracked matches, open retro findings by confidence, the
NVD feed date and the last sweep. Operators get **Re-check against current CVE
data** (`POST /api/retro-match/refresh`), which only queues — the card says how
many listeners went back on the queue, and its 15-second poll shows the worker
draining them. The button is disabled when retro matching is switched off, and
the card says so when the worker is not running on this API instance or no
dataset is loaded. The dataset's own provenance is on `/system`, below.

### Bulk actions

Every row carries a checkbox, and the header one ticks the whole page
([#346](https://github.com/onixus/Shapoclyack/issues/346)). Selection is held
as **finding ids**, not row positions, so it survives the table's poll, a
filter change, and paging away and back — an operator can build a selection
across several pages. A bar appears above the table with the count, **Clear**,
and the verbs:

| Button | Role | What it sends |
|---|---|---|
| **Assign** | operator | assignee and owner team. A field left blank is **not sent**, so the finding keeps what it has; clearing one is its own checkbox (*Unassign every selected finding*, *Clear the owning team*), because "I only wanted to set the assignee" must never be read as "and drop the owning team of all two hundred". Apply stays disabled until at least one of the four decisions is made |
| **Move to…** | operator | one button per lifecycle state; the API refuses the states a given finding cannot reach and says so per id |
| **Link ticket** | operator | tracker, key and URL |
| **Accept risk** | tenant admin | expiry and reason, both required before Apply enables. Files a *request* per finding (#348); each one is approved individually, and nothing is suspended until it is |
| **False positive** | tenant admin | reason and suppression window (1–365 days) |

The two admin verbs are **not rendered** for an operator: the API needs tenant
`admin` for them whether they are applied once or two hundred times, so a
button would only produce a 403 after the form had been filled in.

The select-all box stops at **200** ids, which is the API's own batch ceiling —
a larger selection is two submissions rather than a request the server refuses.
Rows beyond the ceiling are disabled, but an already-ticked row never is, so the
limit cannot be a trap. **Switching tenant clears the selection**, which is the
one change it does not survive: ids ticked in one tenant are `not_found` in the
next, and at the ceiling they would disable every checkbox on a page where
nothing is selected at all.

A batch is a partial success by design, and the console says so rather than
claiming a clean run: the toast reports `N updated, M skipped` with the distinct
reasons, and **the ids that failed stay selected** so the operator can see which
ones are left. A batch the server cut short on its time budget
(`OCTO_BULK_ACTION_BUDGET_SECONDS`) reads differently on purpose —
`N updated, M left — select them again to finish` — because those ids were not
refused: nothing was asked of them, they are still selected, and clicking Apply
again finishes the job. A retried submission that the server recognised as a replay says
`already applied — replayed`: the `Idempotency-Key` is minted once per
submission and held against the body it names until that submission is
answered, so clicking Apply again after a timeout sends the *same* request and
the server replays it instead of applying two hundred transitions twice. The
operator's next, different batch mints its own key.

`/vulnerabilities/view?vulnId=…` is the remediation card:

- lifecycle stepper `OPEN → ACKNOWLEDGED → PLANNED → FIXING → VERIFYING → CLOSED`;
- operator **Move lifecycle** (legal transitions only; the API still 409s an
  illegal move) and **Ownership**;
- **Accepted risk**, whose two halves are shown to two different people
  ([#348](https://github.com/onixus/Shapoclyack/issues/348)). The request form
  (expiry and reason both required, the button reading **Request acceptance**,
  because asking is what it does) is for the tenant `admin`; **Approve** /
  **Reject** appear only for whoever holds `vulnerability.exception.approve`
  in this tenant — the `risk-approver`, who is a plain `viewer` *globally*, so
  the panel gates on the permission and not on the role name. The requester
  does not get the buttons at all, since the API refuses their own signature by
  name; the panel says so instead. A pending request says who asked, until
  when, and that the SLA clock is still running — next to the acceptance in
  force, when the request is for an extension, because those are two different
  windows and two different justifications. A rejected or lapsed acceptance is
  said so in the same panel rather than reading as "no exception", and an
  expiry is read off the date rather than off the workflow state: the worker
  that stamps a lapse runs on a tick, and until it does a window that ran out
  an hour ago must not still read "in force". Undoing is two buttons, because
  it was always two acts: **Withdraw request** takes back your own unanswered
  ask and touches nothing that was granted, and **Revoke acceptance** — offered
  only to whoever holds `vulnerability.exception.approve` — destroys a signed
  window and asks first, naming who signed it and until when, because after
  that click the finding is back under its original deadline, which may be in
  the past. One button did both until this was split, so an admin correcting a
  date in their own extension request lost the acceptance somebody else had
  signed, with no second signature of their own to put it back;
- CVSS / risk / owner / first-and-last-seen / SLA, plus EPSS, KEV and the
  risk explanation copied from the last observing run when that run is still
  on disk;
- for a scan finding, **Detectors** (#451): every check that has observed it —
  `pulse`, `pulse-plugin`, `nuclei` or `nmap-nse`, the template, plugin or script, the host and port it
  saw it on (an entry migrated from the old `script_id` says "any address of
  the asset") and the run that last saw it. This is what a verification
  re-scan is built from and what it has to cover before the finding may close;
  a finding with none recorded says it is held to the older Pulse rule;
- the audit trail (`observed`, `state_change`, `reopened`, `assigned`,
  `exception_requested`, `exception_request_withdrawn`, `exception_approved`,
  `exception_rejected`, `exception_expired`, `exception_cleared`, and the
  verification kinds). Event kinds are labelled in English and Russian; a
  `verification_inconclusive` row is marked amber and its note names each
  detector, host and reason that was not covered; `verification_unreachable`
  ("Not reachable from the scanner") is grey, and its closure reason reads
  "Not reachable from the scanner (not verified)" — it is never
  machine-verified, for an exposure as for a CVE.

For an endpoint-software finding the **Verify** button is not shown at all: the
API refuses the dispatch (`409`) because a re-scan does not observe an installed
package, and offering a button that cannot work is worse than offering none. In
its place the card says the finding is verified by the endpoint's next
inventory snapshot and when it was last observed. The Finding card shows the
`device_id` where a scan finding shows the port.

CWE comes from NVD (the cvss4 overlay) or nuclei's template classification
on the last observation. Missing is shown as empty, never inferred from
the CVE id. A finding that has gone quiet is not auto-closed; the list's stale
filter is how it gets looked at.

## Asset-centric view

`/assets` is the working set of **assets as security objects**
([#136](https://github.com/onixus/Shapoclyack/issues/136)), not a scan-host
list. Each row shows owner, business service, exposure, open tracked
findings and the worst open NIST `estate_risk`. Search matches identifiers,
owner or service.

`/assets/view?assetId=…` is what an analyst opens to decide what to do:

- headline tiles: asset risk, open / unassigned / SLA-breached findings;
- a required-now banner when work is unassigned or overdue;
- **Findings** — tracked findings with lifecycle, SLA and the next required
  action (assign, acknowledge, …), linking to the finding card and the
  Remediation board;
- **Services** — the listeners scans fingerprinted on the asset
  (`GET /api/assets/{id}/services`): port/protocol, service, product and
  version (with the banner), CPE, last seen, and the retro matcher's verdict.
  An `assessed` row shows vulnerable / fixed / not-affected / possible counts,
  with the possible CVEs — NVD says affected, a visible distribution may have
  backported the fix — in a collapsed list, because they are deliberately not
  tracked findings. Every other row says why it could not be assessed
  (`unknown product`, `no version`, `lookalike` — the scan names an engine
  answering as another product, Valkey as Redis or TiDB as MySQL —, `too old`, `no dataset`, or `not yet
  matched`) and shows no counts, so an empty CVE column is never read as clean;
- **Software** — the endpoint Agent's (Lariska) inventory when an endpoint
  is linked;
- **Scan evidence** — last-run ports, host telemetry and raw findings
  (secondary; the working set is the tracker);
- **History** — business-context changes (`GET /api/assets/{id}/events`).

Operators edit owner, service, environment, classification and exposure on
the same page. Exposure is how the asset is *treated*, not a scan fact.
See [asset-context.md](asset-context.md).

`/assets` has the same multi-select as the findings table, with one verb —
**Set context…** (operator): owner email, business unit, criticality,
environment and exposure. Blank fields are left untouched on every selected
asset, so an owner can be filled in across forty assets without flattening
their criticality to whatever the form happened to show. This is the other half
of the four-hundred-clicks problem: asset context is what findings are scored
and prioritised by, so fixing it one asset at a time is what leaves a pilot's
queue unsorted.

**Import…** in the `/assets` header loads a CMDB/AD export
([#350](https://github.com/onixus/Shapoclyack/issues/350)). It is shown to
whoever holds `asset.import` **in the active tenant** (`can(user, {permission:
"asset.import"})`) — a tenant admin whose account is globally a viewer sees it,
a global operator does not — and the API refuses everyone else regardless. Pick
a `.csv` or `.json` file (read as UTF-8, falling back to Windows-1251 for an
Excel export from a Russian locale; the dialog shows which), choose the source
(`cmdb`, `ad`, `other`), whether to overwrite values an operator set by hand and
whether to link new IPs and names to the asset a row matched
(`link_new_identifiers`), then **Preview**: a dry run whose counts cover the whole file and whose table
lists the first 200 rows, conflicts and invalid rows first, each with its reason
or its field changes. **Apply** is enabled only after a preview of the same file
and options that would change something; changing the file or an option drops
the preview, both buttons stay off while a newly picked file is being read, and
a preview answer that arrives after the file changed is discarded. The result
toasts follow the console language. The apply carries an `Idempotency-Key`, so clicking it again after a
timeout replays rather than imports twice. See
[asset-context.md](asset-context.md#cmdb--ad).

## Exposure and MSSP

`/tenants` is the provider comparison ([#139](https://github.com/onixus/Shapoclyack/issues/139)):
each customer row is estate risk, open work, SLA breaches, KEV, unowned
assets, and **declared** internet-facing assets. The same tenant set as
`GET /api/tenants` — an operator of one customer does not see the others.
Open switches the console into that tenant.

**Scan scope** on a tenant row (admin only) opens that customer's approved
scanning scope (#226) — the thing a fresh installation has none of, which is
why its first scan is refused. The dialog shows what is approved now, with the
admin and timestamp each entry was written under, and an editor seeded from it:
per row an effect (`allow`/`deny`), a kind (`cidr`/`domain`), a value and a
note. Approving `PUT`s the whole list, because the API replaces the scope
rather than patching it — a scope is evaluated as a set, so there is no
half-applied state that is safe to enforce. The button stays disabled until
something changes, an empty list is offered with a warning that the tenant will
then not be able to scan anything, and the value checks in the browser are
warnings under the row rather than gates: only an empty value stops the
request, everything else is sent and the API's `422` is shown with its own
text. The scope is re-read at the moment of the write and the approval is
refused if it moved in between — the endpoint replaces the whole list and has
no ETag, so two admins with the dialog open would otherwise silently undo each
other; the editor then starts again from what is approved now. Beneath the
editor the tenant's **promoted related domains** (org_profile M4) are listed
read-only — operators add those underneath the scope and every scan they start
carries them, so the admin approving the scope can see them. An operator never
reaches the dialog: the **Scan scope** action is only on the row for an admin,
and the hint at the foot of the page says who approves a scope.

`/exposure` lists assets by operator-set `exposure_level`. It is explicitly
not "what the scanner saw on the internet" ([#171](https://github.com/onixus/Shapoclyack/issues/171)).

`/threats` is open tracked findings currently on CISA KEV. `in_kev` and
`exploit_maturity` are copied from the last observation onto the tracker so
the list survives run pruning.

Attack paths (exploit chaining) are not drawn. The attack-surface page is
one run's topology, with an **Ownership** mode (P4.3): operator-set
`business_unit` / `owner_email` first, unowned names clustered by
registrable domain and labelled as a domain. ASN is the network, not the
owner. A filter answers "what does this unit expose".

## Geo Map

`/geo` places one run's alive hosts on a world map and colours each marker by
the worst finding on the hosts it covers (critical → no findings). Markers
cluster by position, and marker area is proportional to host count.

What the map claims, and what it does not:

- A GeoIP coordinate is the **registered position of the network** — usually a
  city or country centre — never the machine. Treat a marker as "this network
  is announced from around here", not as an address.
- Hosts whose GeoIP record has a country but no coordinates are plotted at that
  country's centroid and drawn with a **dashed ring**, with a count called out
  above the map. They are a coarser claim than the solid ones, and mixing them
  silently would present a guess as a measurement.
- Hosts with neither — private addresses, or an installation with no GeoIP
  database configured — are listed under **Unlocated hosts** rather than
  dropped, so the map never reads as the whole estate.

Run sub-resources are `limit`-only by design (ROADMAP P3.2), so a run larger
than one page arrives truncated. The page says so in a banner rather than
presenting a partial estate as complete, and a host's finding count always
comes from the server-side per-host total rather than from the truncated
findings page.

The map is a self-contained SVG with no runtime dependency and no external
tiles: nothing on this page calls out of the browser, which also means it works
in an air-gapped install. The land outline and country centroids are generated
into `web-next/src/lib/geo/world-map.ts` by
`web-next/scripts/generate-world-map.mjs` (run by hand; the output is
committed) from Natural Earth 110m data.

Coordinates come from a **City**-edition GeoIP database (`enrichment.geoip`).
With a Country-edition database every marker is country-level, which the page
states rather than hides. See
[configuration.md](configuration.md#enrichment-sources).

## Screenshots

The run view has a **Screenshots** tab for an operator or admin. Viewers do
not see the tab; a saved `tab=screenshots` link opens Findings for them, and
a PNG request still returns `404`. The tab lists the operator-only manifest
(`GET /api/runs/{id}/screenshots`): host, port, scheme, how many form fields
were covered, and whether the PNG is still available. Retention deletes
pixels and leaves the row with `available: false`. `screenshots.json` remains
a text artifact in the Artifacts list.

The System page and configuration editor expose `screenshots.enabled`. Turning
it on does nothing until the isolated screenshot-worker Deployment is running
and the scanner has `SCREENSHOT_WORKER_URL`. The scanner image itself has no
browser. See [API access rules](api-and-rbac.md#restricted-artifacts).

## SARIF viewer

A run that produced `sarif.json` gets a viewer rather than a raw download.
In the run's **Artifacts** panel that artifact opens a SARIF dialog which
renders the OASIS SARIF v2.1.0 document — rules, `level`, message and the
`host:port` location of each result — in the console's own severity vocabulary.
`/reports` keeps it as a per-run **SARIF** download button. Either way the file
is a normal artifact, so it can be handed to GitHub Code Scanning, GitLab
Security, DefectDojo or a SIEM unchanged.

## Sensor fleet and deployment

`/agents` is the **Sensors** page — the fleet of sensors, the remote scanning
nodes that run `agent/worker.py`, claim scan jobs and upload results (API
resource `agents`, `agent_kind = scanner`; see the Terminology section in
[README.md](README.md)). It is not the place for the Lariska endpoint Agent,
which lives on `/endpoints`. The page shows status, version, telemetry,
deregistration and remote upgrade. It takes `operator`; the two actions in the
**Deploy Sensor** dialog that hand out a credential — **Generate key** and the
SSH push — take `tenant.credential.manage`, and the push the tenant `admin`
rank on top, and answer `403` for an operator
([#231](https://github.com/onixus/Shapoclyack/issues/231),
[#504](https://github.com/onixus/Shapoclyack/issues/504)). A `token-admin`,
who holds that permission at rank 1, is shown the page for the dialog: the
tiles and **Deploy Sensor** render, the fleet list does not (`GET /api/agents`
stays `operator`) and a line says so in its place. The page refreshes
on a poll, so it reads as a live view rather than one that needs reloading.

The tiles above the table are `GET /api/agents/summary`: total, online /
active, scanning (busy), stale / offline and **updates available** (outdated
against the server's target version).
Below them, a warning appears only when sensor **client certificates** need
attention ([#309](https://github.com/onixus/Shapoclyack/issues/309)): how many
sensors' newest certificate runs out within `OCTO_AGENT_MTLS_EXPIRY_WARN_DAYS`
(amber) and how many have run out altogether (red, since under
`OCTO_AGENT_MTLS_MODE=required` those sensors are refused), with the mode the
installation runs in. The hint under it says what an expired certificate does
on the sensor: it is no longer presented, an enrolled sensor enrols again by
itself, and one with a mounted certificate works without it under `optional`
and is refused under `required` until the certificate is renewed. It also names sensors refused in the last day while
another host holds their certificate (red: somebody else enrolled with their
token, or they lost their key) and sensors a revocation locked until their
enrolment is reset. A fleet without certificates, or one whose certificates
are all comfortably valid, shows nothing. The counts are the summary's
`client_certs_expiring` / `client_certs_expired` / `client_cert_conflicts` /
`client_cert_locked`, and the locked sensors are named by id
(`client_cert_locked_agents`, the first 50) — a deleted one is listed nowhere
else, and the enrolment reset takes its id; which sensor holds which
certificate is `GET /api/agents/{id}/certificates`
([operations.md](operations.md#sensor-client-certificates)).
A row opens a details drawer with the sensor's heartbeat metrics — OS and
architecture, CPU, memory, disk, load and uptime — its capabilities, current
job, and an **Upgrade** action. Upgrade marks the sensor (`upgrade_requested`)
and the button then reads as requested; it does not push anything to the host.
The host is upgraded there — see
[operations.md](operations.md#sensor-installation-and-upgrade).

**Sensor State** in the drawer is the operator's verdict on the sensor, and it
sits apart from the status badge because the two say different things
([#308](https://github.com/onixus/Shapoclyack/issues/308)): the badge is what
the sensor reports about itself, the state is what an operator decided. The
**Disable** and **Quarantine** buttons take a reason, which is shown to the
sensor itself and to whoever opens the drawer next; **Re-activate** clears it.
Both take tenant `admin` and answer `403` for an operator. A non-`active`
sensor carries a second badge in the table and in the drawer header — only when
it is not active, since a badge on every healthy sensor would say nothing.

**Deregister** now offers *Also revoke its provisioning key*, off by default
because one key commonly provisions a whole fleet. Left off, the deregistration
is a pause: the host still holds the key and re-registers on its next poll, and
the toast says so rather than letting the operator assume otherwise. Ticked, it
names the size of the fleet it is about to stop — "This key also provisioned 12
other registrations" — the count is every agent row on the key, sensors and
endpoint Agents alike — read from the sensor before the click rather than
reported in the answer afterwards, which is too late to be a warning.

The **Deploy Sensor** dialog has four tabs. **Remote SSH Push** installs onto a
host the platform connects to itself: host, port, username, either a password or
a private key, an expected SSH host key fingerprint, and optionally Docker. The
dialog polls the deployment and shows the stages (connect → mint credentials →
run installer → verify heartbeat) with the remote installer's output inline.
Credentials are used for that run and not stored, but they do travel to the API.

**Expected SSH host key fingerprint** is required the first time this tenant
deploys to a host, and the deployment is refused without it — the operator's
SSH credentials and a new provisioning key travel over that connection.
**Read from host** reports what the target currently offers; that is a claim by
whoever answered, so the dialog says to confirm it on the host itself before
pressing **It matches — use it**. Once accepted the key is pinned and later
deployments to that host need nothing. If the target ever offers a different
key the push fails with both fingerprints named — see
[operations.md](operations.md#ssh-push-deployment) for what to do about it.

The **Linux One-Liner**, **Docker Container** and **Kubernetes** tabs show
copy-paste snippets, and they open with a `<PROVISIONING_KEY>` placeholder
rather than a live key (`GET /api/agent/deployment-command`): opening the
dialog must not create a tenant credential. **Generate key** mints one
(`POST /api/agent/deployment-command`) and fills the snippets in.

The **Kubernetes** tab is `k8s/shapoclyack/examples/agent-deployment.example.yaml`
with this installation's URL in it: a `network-scan-executor` namespace labelled
`pod-security.kubernetes.io/enforce=privileged` (the sensor needs `NET_RAW` and
`NET_ADMIN`, which `baseline` does not admit) and a Deployment with the hardened
securityContext of `docs/k8s-hardening.md`. The manifest never holds the key, so
it can be committed; the Deployment reads it from Secret `shapoclyack-agent`
(key `provisioning_key`), and the tab shows the command that creates it —
`printf '%s' <key> | kubectl … create secret generic … --from-file=provisioning_key=/dev/stdin`,
run after the apply. Until then the pod waits in `CreateContainerConfigError`.
All three container snippets run `ghcr.io/onixus/shapoclyack-aio` at this API's
release tag, and the Docker ones add `NET_RAW`/`NET_ADMIN`, without which
naabu and pulse fail to start.

The minted key is plaintext in that one response and is hashed at rest, so the
dialog says it cannot be shown again — copy the command before closing. Keys
that were generated and never used are revoked from the tenant's provisioning
keys, not from this dialog.

Removing a sensor from this page forgets its registration. A process still
running on the host re-registers on its next heartbeat; stop it there first.

## Compliance posture

`/adoption` reads `GET /api/adoption?window_days=…` (30/90/180/365 from the page)
and renders it as tiles and three panels. A share the API could not compute —
no closures, no assets — is shown as `n/a`, never as 0% or 100%: an empty
denominator is not a verdict in either direction. Everything on the page is
computed inside the installation from the tenant's own tables; nothing is sent
anywhere, which is what makes it usable as the precondition ROADMAP Track E
names for judging its own features.

Two sections were added with the false-positive loop, and both are there to stop
a number reading better than the estate.

**Noise** counts what was closed as never having been real, apart from what was
remediated. The Closed tile says so in as many words, because the two used to be
one number: a quarter spent marking findings as noise would have read as a
quarter spent fixing them. The section carries the suppressions in force, the
ones that have lapsed and are waiting for a second look, the verdicts the
scanner **broke by evidence** — the number that says whether one was hiding
something — and the median time to a verdict, which is triage speed and is
deliberately not part of MTTR. Two tables split the noise by detector and by
observer (`scan` against `endpoint_software`); a rate needs at least 20 closures
behind it and is shown as `n/a` below that, with the raw counts still on the
row, because one verdict out of one closure is not a 100% error rate. The quiet
observer is listed even with no verdicts — it is the comparison that makes the
other row mean anything.

**Coverage** answers the question underneath every other number on the page: is
the scanner looking at the whole of what it was allowed to look at? The scanned
share is read from a column only the scan-ingest path writes, never from
`last_seen`, which an endpoint Agent's (Lariska) inventory check-in also moves —
a fleet of Agents reporting on schedule used to make an unscanned estate look
fully covered. There is no backfill, so the columns fill one run at a time after an
upgrade, and both scan shares read `n/a` until enough of the estate has any scan
history for a share to be about the estate rather than about the rollout: no
coverage *data*, which is not the same as no coverage. **Assessed for
vulnerabilities** is a separate reading, because a discovery sweep covers an
asset for inventory and says nothing about its vulnerabilities; it counts a run
only when the run's own stage manifest shows a vulnerability stage that actually
ran, since `vulnerabilities.json` is exported by every run whether or not
anything looked.

**Approved ranges reached** counts approvals, not addresses. A share of the
approved *address space* answered 2.9% for a fully scanned /22 with thirty live
hosts — a statement about how empty IPv4 subnets are — and could not tell an
empty range from one nobody had ever scanned. The unit is now the approval
somebody wrote down: how many approved ranges contain an asset a scan reached
inside the window, with the ranges that contain none listed by name underneath,
which is the part an operator acts on. Deny rows are not approvals and are
counted separately; a wildcard or a domain suffix is no address space at all,
so those entries are named apart rather than counted as missed.

On `/vulnerabilities/view`, an admin gets a **False positive** card beside
Accepted risk: a reason and a suppression length between 1 and 365 days, both
required. A finding under an unexpired verdict wears a `Suppressed until …`
badge in the header next to its closure reason — the badge tracks the
*suppression*, not the verdict, because a lapsed verdict leaves the closure
reason in place and stops holding the finding down, which is the whole point of
the expiry.

`/compliance` reads `GET /api/compliance/frameworks` and
`GET /api/compliance/{framework_id}`, and shows one framework's control table
for the selected tenant. Each row carries its status, the failing and accepted
counts, and expands to the evidence behind it. The row title is the regulator
point (`citation`: `п. 3.3 № 117`, `№ 239 АУД.2`), not the catalogue label.
`КК`/`КУ`/`КУ-сроки`/`КО`/`ОД`/`ПК` and every `КИИ.*` id stay internal; a
control with an empty source is **No source data**, not a regulator verdict.
The five Russian catalogues show Russian verdicts instead — **Соответствует** /
**Не соответствует** / **Не оценено**, with «не соответствует: N» and
«принятый риск: N» on the row — and a failed row shows the **Рекомендация**
text under the rationale (the API's `recommendation` field, built from the
signals that failed the control; empty at passed and not assessed). The score
caption for them is «Доля оценённых пунктов, которые прошли», never a
percentage of conformity with the document.

Three things on the page are deliberate rather than decorative, and should stay
that way if it is restyled:

- the evidence base says how many findings an unexpired **false-positive
  verdict** is holding out of the assessment. A control can pass because the
  estate was fixed or because the findings behind it were marked as never real,
  and the score is the same number either way; it is not docked for a verdict,
  but the reader of a compliance page is the reader who has to be able to tell
  the two apart;
- a control with no evidence in this tenant is **`not_assessed`**, shown with
  its reason, and excluded from the score — an empty estate scores nothing, not
  100%;
- accepted risk is counted and shown per control, but does not fail it;
- the score is the share of *assessed* controls passing, and is rendered under
  the catalogue's own scope note, so it cannot be read as compliance with the
  standard.

There is no cross-tenant view here even for a platform admin: a control status
is a statement about one organisation. See
[reports-and-compliance.md](reports-and-compliance.md).

## Report factory

The `/reports` page keeps per-run artifact discovery and adds the report factory
above it: per-tenant branding (`admin`), templates (`operator`), scheduled
delivery (`admin`) and on-demand generation (`operator`). A generated report is
one body rendered as PDF, HTML, JSON, CSV or XLSX (spreadsheet cells that
would run as formulas are escaped), so the JSON an MSSP pipes into its own
portal is the same report as the PDF its customer opens. Delivery is recorded
per recipient rather than per report.

## Usage and quotas

`/usage` is what the tenant has consumed against what was sold (ROADMAP Track E).
It reads `GET /api/usage?history_months=12` for the selected tenant and shows:

- **This period** — assets and scans as used against limit, with the remaining
  count. The period is one UTC calendar month, named on the page with the date
  it resets, because that is what a contract covers.
- **Scan volume** — twelve months of scans per month, oldest first, empty
  months drawn as zero bars rather than skipped, so a quiet quarter does not
  read as missing data.
- Whether the limit is one **sold to this customer** or the **platform default**
  they inherited (`quota_source`), plus the note, who last changed it and when.
  "Unlimited because we sold it" and "unlimited because nobody configured this"
  are not the same answer at renewal.
- Whether enforcement is on at all. With `OCTO_QUOTA_ENFORCEMENT_ENABLED` off
  the page is a meter and nothing is refused.

An unlimited resource shows as **unlimited**, not as a bar at 0% or 100%: the
API sends `null` for the limit and for both derived shares, and the page keeps
that distinction — a full-looking bar against no limit reads as an outage.

For a platform admin the page adds two things a customer never sees: a
**cross-tenant table** (`GET /api/usage/tenants`) of every tenant's assets and
scans this period, so "who is near their limit" is one screen rather than
twelve, and a **quota editor** (`GET`/`PUT /api/tenants/{id}/quota`) with the
two limits and a note. Blank or `0` in a limit field means unlimited for that
tenant. Editing is admin-only for the reason scan-scope approval is: an
operator who could raise their own quota is the control removing itself.

The consequences of a quota show up elsewhere in the console rather than here.
A scan refused because the month's entitlement is spent answers `429` on
`POST /api/jobs` (the launcher on `/scans/*`), with the limit, the count and the reset date in the error text — the
operator sees the refusal where they started the scan. An **asset** limit never
fails a scan and produces no console message at all: the run succeeds, the
assets already in the inventory get its data, and only newly discovered hosts
are left unregistered. That refusal is visible in the API logs and in
`octo_quota_denied_total{resource="assets"}`, not in the UI. See
[api-and-rbac.md](api-and-rbac.md#usage-metering-and-quotas).

## Endpoint inventory and patch gaps

`/endpoints` lists endpoint devices — hosts with the Agent (Lariska) installed
— their installed software and recent changes, and — when the software→CVE matcher has vulnerable rows with a
published fix — a **patch-gap panel** that regroups those findings by the
package that actually gets upgraded and names the command. The panel stays
hidden when nothing is outstanding. The asset page's Software tab carries the
same per-device card with a copyable command.

A vulnerable package with no published fix is counted separately and carries no
command. See [software-cve-matching.md](software-cve-matching.md).

The **Matched CVEs** panel links each row to the tracked finding it produced, so
the panel and the Vulnerability Center are not two unconnected places talking
about the same CVE on the same host. A row with no finding says **why** rather
than showing a dead link, and the four reasons are four different facts: the
release is already fixed on this host, the release is not affected, the vendor
has published no fix, or the match is below the severity floor (or has not been
folded in yet). Only a `vulnerable` match with a published fix becomes a
tracked finding ([why](software-cve-matching.md#lifecycle-tracked-findings)).
One string covered all four until 2026-09-08, so an operator could read "no
published fix" on a row with the fix printed in the next column.

## Users & access

`/users` is where an installation stops needing curl for onboarding. Tabs:
**Users** (create with role, initial password and optional email — set in the
same transaction, so a refused address leaves no half-created account; change
role, set email, disable, reset password, delete — never offered for the
signed-in account), **Tenant membership** (grant, change, revoke per tenant;
a platform admin needs no rows), **Provisioning keys** (list and revoke; the
key for a sensor is *created* on `/agents`), **Sign-in audit** (`GET /api/auth/events`,
paged, filter by outcome) and **My account** (own password, and a link to
`/security` for the second factor), which is the
only tab a non-admin sees. The Users table also carries **Reset MFA**, the
admin-only clearing of somebody else's second factor — it ends that account's
sessions and is recorded as `user.mfa_reset` (#315). The Users table shows each account's tenant
memberships from `UserInfo.tenants`.

The roles the membership tab offers come from `GET /api/rbac/roles` — the
platform's own catalogue, with the description it publishes for each role shown
under the picker — rather than from a list the console keeps. While it kept
one, the five roles [#318](https://github.com/onixus/Shapoclyack/issues/318)
added (`auditor`, `scan-operator`, `scope-approver`, `token-admin`,
`risk-approver`) existed in the API, in the migration and in these docs, and
could not be granted from the UI that exists to grant them. `platform-admin` is
never offered: it is a property of an account, not a grant inside one tenant.
A membership naming a role the catalogue no longer lists keeps showing that
role, because an empty picker would demote the member on the first edit. The
account's *global* role — the **Users** tab, `users.role` — is still the three
original names and is still a fixed list.

## Roles & members

`/access` is the tenant's own counterpart of the membership tab above, for the
tenant the switcher is on. The membership tab is a platform page — `/users`
hangs off the account's global `admin` role — so before it the tenant's own
admin, whom `tenant.member.manage` lets the API serve, had no screen for it.
The page is gated on `tenant.member.read` **in the selected tenant** and never
on the account's role; the two panels on it are shared with `/users`
(`web-next/src/components/tenant-members-panel.tsx` and
`tenant-roles-panel.tsx`).

**Tenant roles** lists the roles the tenant defined
([#318](https://github.com/onixus/Shapoclyack/issues/318), see
[api-and-rbac.md](api-and-rbac.md#tenant-defined-roles)) with their rank,
permissions and how many members hold each. **New role** and the edit dialog
offer only what the API will accept from the signed-in principal: ranks up to
its own, permissions it holds (plus the two approvals, for a member manager
at the admin rank — below it they are not offered, as the API refuses them),
and never a permission the catalogue marks not `tenant_grantable`. The
separation-of-duties conflicts (an approval above read rank, or with
`tenant.member.manage`) are named in the dialog before saving. A role above the
principal has no edit or delete control. Deleting a role somebody holds asks
where its members go and cannot be confirmed without an answer.

**Members** is the membership editor, with the same ceiling: the role picker
offers the built-in and tenant roles the principal may grant, and a member
whose current role is above the principal is shown as text, without a picker or
a revoke button — the API refuses both.

Rank-gated doors read `tenant_rank` from `/auth/me` before the console's own
rank table, which knows only the built-ins: by name a tenant role would score
1 whatever it was defined as.

## What the console hides, and how it decides

Every gate in the console asks one function — `can(user, requirement)` in
`web-next/src/lib/authz.ts` — and every requirement mirrors the dependency the
route behind it is written with:

| In the console | On the API | Reads |
| --- | --- | --- |
| `permission: "…"` | `require_permission` | the permission list from `/auth/me`, scoped to the selected tenant |
| `minRole: "operator"` | `require_tenant(Role.operator)` | `tenant_rank`, the rank of the role held **in that tenant** (the built-in table for `tenant_role` on an API that does not send it) |
| `globalMinRole: "admin"` | `require_role(Role.admin)` | the account's own `role` from the JWT |

Which matters because since [#318](https://github.com/onixus/Shapoclyack/issues/318)
authority lives in the membership, not in the account: a `scan-operator` is a
global `viewer`, and the console used to compare every menu entry and half the
page gates against that global role. The result was an account that the API
served `GET /api/jobs` while the console hid Scan jobs, both scanning surfaces,
Sensors, Schedules and the quick-launch buttons from it. Only two entries are
still on the global role, and deliberately: `/tenants` and `/users`, whose
routes resolve their own tenant set and are gated on the `TokenUser`.

This is presentation only. The API refuses what it refuses whatever the menu
shows; the gate exists so a viewer is not handed eleven doors that all open
onto "operator role required".

## Audit trail

`/audit` reads `GET /api/audit` — the administrative trail (#327), which is a
different question from the **Sign-in audit** tab on `/users`: that one is who
signed in, this one is what they changed. One row per change, newest first, with
`before → after` rendered in the row rather than behind a dialog — that document
*is* the answer the page exists for, and it arrives already redacted, since the
API replaces every credential-shaped field before storing it.

Filters are exact matches (action from a fixed list, actor, resource id) plus a
time window. The action list includes the SCIM token and group actions
(`scim_token.*`, `scim_group.*`, #316); what an identity-provider resync or a
SCIM push did to accounts is under the ordinary `user.*` and `membership.*`
actions, told apart by the actor (`oidc:<issuer>`, `scim-token:<name>`) and
`"source": "idp"` in the document; the two export buttons stream **every** matching event as CSV or
NDJSON, not the page on screen. The export goes through axios like the run
artifacts do, because a plain `<a href>` would not carry the bearer token.

The tenant switcher scopes the page: naming a tenant narrows the trail, and a
platform admin with none selected reads every tenant plus the platform-level
rows (account creation, config changes) that belong to no tenant. The query is
fired regardless of the account's global role — "admin" on this endpoint means
admin *in the tenant*, which the JWT does not carry. The API is the boundary,
and a caller who is admin nowhere gets the 403 the page renders.

`before → after` is a diff, not a pair of snapshots, wherever a snapshot would
be mostly noise: a scan scope shows the entries `added` and `removed` with the
scope's total count, and a config change shows only the dot-paths whose value
moved (`"[unset]"` where a path was not overridden).

## Integrations

`/integrations` exposes the webhook subsystem (`OCTO_WEBHOOKS_ENABLED`; when it
is off the page says so instead of listing nothing). **Subscriptions**: plain
webhooks and the Jira / ServiceNow / DefectDojo / GitHub / GitLab transports that open tickets
from the Remediation board and sync status back; per row Test, Rotate secret
(HMAC transports — the new value is shown once), Edit (including a new
tracker token via `secret`, left empty to keep the current one) and Delete. The form edits the adapter target only (project, repository, table, test); mapping keys set through the API (templates, labels, severity and target rules, `auth_mode`) are kept when a subscription is saved.
**Deliveries**: the paged delivery log with Retry on dead deliveries.
Operators read, admins change.

The event-kind checkboxes carry, after the five asset events, the eight
remediation-workflow kinds — *SLA due soon*, *SLA breached*, *Risk acceptance
expiring*, *Finding state changed*, *Finding reassigned*, *Scan failed*,
*Report generated*, *Agent offline* (`agent_offline` — a sensor that stopped
heartbeating)
([#349](https://github.com/onixus/Shapoclyack/issues/349)) — and last *Audit
trail (every action)*, the `audit.*` kind
([#328](https://github.com/onixus/Shapoclyack/issues/328)), which delivers
every administrative change in the tenant. All nine have to be ticked:
leaving every box clear still means every *asset* event, so a subscription made
before the trail or the workflow events existed does not start receiving them.
What the platform *does* about a missed deadline — reassign, raise the
severity, mail the asset owner — has no console page yet and is configured
through `PUT /api/vulnerabilities/sla-escalation`
([vulnerability-lifecycle.md](vulnerability-lifecycle.md#workflow-events-and-sla-escalation)).
The API
also accepts a single action (`audit.user.role_change`); the console does not
offer twenty-odd more checkboxes for that, but a subscription that names one
keeps it through an edit and is listed with the kind exactly as the server holds
it rather than as a message key it has no translation for.

## Wordlists and service tokens

`/wordlists` uploads tenant-scoped subdomain and bucket dictionaries
(operator-only; a viewer gets a refusal panel, not an empty table) for selection
per scan — see
[configuration.md](configuration.md#tenant-uploaded-wordlists). Re-uploading
under an existing name replaces it; deleting one does not affect a scan already
running.

`/service-tokens` issues and revokes non-interactive API credentials for the
selected tenant. The menu entry and the panel are gated on
`tenant.credential.manage` **in the selected tenant** — its own admin or a
`token-admin`, not the global admin role, which is what the gate compared
against before #318 and which hid the page from exactly the people it is for.
Without the permission the panel names it instead of showing the form. A
platform admin has to have a tenant selected: the token is confined to that
tenant, a role, and its scopes — and the role it may be issued with is capped
at the issuer's own, so a `token-admin` can mint a `viewer` token and not an
`admin` one. The secret is shown once, at creation. See
[api-and-rbac.md](api-and-rbac.md#service-tokens).

## Finding presentation

Run findings may include both confirmed vulnerabilities and lower-confidence exposure/hypothesis records. Where available, the UI displays:

- contextual score;
- CISA-style decision/priority;
- one-line risk explanation;
- KEV marker;
- unconfirmed/confirmation-required state.

Do not equate every row with a confirmed CVE. `finding_class`, `confidence`, `requires_confirmation`, and evidence fields are part of the finding contract and should remain visible enough for an analyst to understand why an item was prioritized.

## Pulse plugin repositories

The scanner configurator on `/system` edits two installation settings:

| Path | What the field does |
|---|---|
| `service_probe.pulse.plugins_dir` | Directory of `*.rhai` files. Empty keeps the usual order: `OCTO_PULSE_PLUGINS_DIR`, otherwise the checkout under `scanner/pipeline/pulse_data/plugins` when those files are present, otherwise `/var/lib/shapoclyack/pulse-plugins` |
| `service_probe.pulse.plugin_sources` | Git repositories `scripts/fetch-pulse-plugins.sh` installs into that directory. Each row is a name, a repository URL, a ref, the 40-character commit that ref must resolve to (omit it only when ref is that full commit), and an optional directory inside the repository. A branch or tag without that commit is refused. A cluster install does not set the local-development opt-in |

An empty source list does not require a fetch receipt. A non-empty list must
match `.shapoclyack-plugins.json` in the directory, or the run loads no
plugins. The first row keeps a file name; a later row with the same name is
recorded and not installed. At most eight repositories. `https`, `ssh`,
`file` and `git@host:path` are accepted. A password in the URL, and plain
`http`, are refused.

Saving writes an installation override (`PUT /api/config`, platform admin).
It applies to scans that run on the API host. A sensor job's overlay does not
carry either value: the directory is a path on this host, and the list is the
receipt this host's fetch wrote. A sensor keeps the copy installed on that
sensor. A speed profile cannot point at another repository.

The console does not clone the repositories. Run
`scripts/fetch-pulse-plugins.sh` on the host that will load the scripts, then
save the same list here if that host is the API. See
[Pulse plugins](pulse-plugins.md#content-from-git).

## Enrichment freshness on `/system`

The Enrichment Databases table badges each dataset one of four ways, in that
order of precedence:

| Badge | Meaning |
|---|---|
| `missing` | No file at the path |
| `stale` | Older than 30 days, or the API said so |
| `stub` | Present and loadable, but under the size a real feed publishes |
| `fresh` | Present, current, and above that floor |

`stub` reads `usable` from `GET /api/system` — the build's own verdict against
the per-dataset floor in `scripts/enrichment_manifest.py`. It is there because
the other three columns cannot produce it: the committed advisory seed is
present, has the build's own mtime and a non-zero entry count whether it holds
eight advisories or four hundred thousand, so a fresh offline install rendered
green while matching answered `unknown` for everything outside the seed. Hover
gives the reason.

A `usable` of `null` — no manifest beside the data, which is every image built
before the manifest existed — is left to the age check and badges as it did
before. "Nothing recorded" is not "the data is bad". See
[configuration.md](configuration.md#provenance-what-the-image-actually-shipped).

The `nvd_cpe` row — the NVD CPE-range file behind retro CVE matching — also says
what the matcher actually loaded from it, read from
`GET /api/retro-match/status`: the number of products and range statements and
the feed date, or the load error when the file is present but unusable. The
file's age says when it was written; this line says whether the matcher can use
it.

## Scan scope refusals elsewhere

A tenant's **approved scanning scope** (#226) is edited on `/tenants` (above).
The rest of the console shows its consequence: starting a scan outside the
scope answers `403` on `POST /api/jobs` (the launcher on `/scans/*`), with the
offending targets in the error text,
and a tenant whose scope was never approved cannot start one at all. Since #244
saving a **schedule** outside the scope answers the same `403` on `/schedules`
instead of silently never firing, so the schedule form surfaces the refusal
where the operator is standing. See
[api-and-rbac.md](api-and-rbac.md#approved-scanning-scope).

## The maintenance calendar on `/schedules`

A schedule that did not fire last night and a blackout window that was open
last night are the same fact, so the calendar is rendered above the schedule
table rather than on a page of its own
([#352](https://github.com/onixus/Shapoclyack/issues/352)).

The panel appears only when there is something to say — an installation with no
windows and no freeze sees the page exactly as before. When there is, it shows:

- **a banner**, taken from the server's own admission verdict rather than
  recomputed in the browser: "scanning is paused by the maintenance calendar"
  with the window that refused and when scans resume, or "change freeze is on"
  with the note and who set it. A freeze deliberately shows no resume time —
  it ends when an admin lifts it, and a countdown would be invented.
- **the windows**, with the stored `RRULE` shown verbatim next to the wall
  clock and the IANA zone it is read in (`FREQ=WEEKLY;BYDAY=SA at 22:00
  Europe/Berlin, 4h`). The rule is not paraphrased: it is what an admin edits
  and what the API validates, and a prettified version that drifted from it
  would be the console misreporting what is stored. An asset-group window shows
  the group's name *and* the targets that define it, because the name alone
  does not tell a reader whether their scan is inside it.
- **the freeze switch**, for an admin only, with the note that the refusal will
  quote back at whoever tries to start a scan.

The calendar refetches on a minute's interval: a blackout opens at 22:00
whether or not anybody reloads the page, and a banner saying "scanning allowed"
ten minutes into a blackout is worse than no banner. Windows themselves are
created and edited over `/api/maintenance-windows` — the console shows the
calendar and offers the one control an admin reaches for in a hurry. A blocked
manual scan answers `409` on `POST /api/jobs`, so the launcher on `/scans/*`
surfaces the same refusal as an error toast.

## Error toasts and the request id

An error toast shows what the API said. For a **server-side** failure (`5xx`)
it also appends `(request id: …)`, taken from the response's `X-Request-Id`
([#330](https://github.com/onixus/Shapoclyack/issues/330)) — that is the token
an operator greps the API logs for, and it is the only actionable thing a `500`
carries. A `4xx` gets no suffix: its message already says what the request got
wrong, and the id would be noise in a validation toast. When the console is
served from a different origin than the API, reading the header depends on the
API naming it in `expose_headers`, which it does; without that the toast is
simply unchanged.

## Current versus planned UI

The shell now follows the roadmap's information architecture: risk workflows first, then the two scanning surfaces, then the operations that serve both (runs, schedules, sensors, reports) and administration. What is still planned — attack paths, ticket views beyond the link, role-specific dashboards — is documented in the [UI/UX redesign roadmap](ui-ux-redesign-roadmap.md), not mixed into this current-state guide.

## UI development

```bash
cd web-next
API_PROXY_TARGET=http://127.0.0.1:8080 npm run dev
```

The production export does not use Next.js rewrites. FastAPI serves static files and `/api` on the same origin.

## Documentation rule

When a route, navigation item, role requirement, tenant behavior, or user-visible finding field changes, update this guide in the same PR. Product ideas that are not yet implemented belong in the roadmap, not in the current surface table.
