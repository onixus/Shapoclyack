# Report factory and compliance mapping

Two features that answer the same question from opposite ends: *what do we tell
the customer?* The report factory renders and delivers the document; the
compliance mapping supplies the part of it an auditor reads.

Scope note up front, because it governs everything below: **this platform does
not certify compliance**. It reports which controls its own evidence can speak
to, and what that evidence says. A control it cannot observe is absent from the
catalogue or reported as *not assessed* — never as a pass.

---

## Compliance mapping

### How a control gets a status

Findings and estate facts are classified into a small closed vocabulary of
**signals** (`api/services/compliance/signals.py`), and each framework's
catalogue (`frameworks.py`) is written against that vocabulary rather than
against CVEs. Adding a framework is a catalogue entry; fixing how a weak-TLS
finding is recognised fixes it for every framework at once. Eight catalogues
ship: PCI DSS 4.0, CIS Controls v8, ISO/IEC 27001:2022, and the five Russian
ones described [below](#the-russian-catalogues).

| Signal | Raised by |
|---|---|
| `unpatched_cve` | An open finding carrying a CVE id |
| `overdue_remediation` | An open finding past its SLA deadline |
| `overdue_fstec_window` | An open finding older than the FSTEC remediation window for its severity (24 h critical, 7 d high, 4 w medium, 4 m low) — the regulator's clock, not the tenant's SLA |
| `known_exploited` | A finding on the CISA KEV catalogue |
| `internet_exposed_finding` | A finding whose service was observed as internet-facing (#171) |
| `weak_cryptography` | TLS/certificate/cipher findings |
| `insecure_protocol` | Telnet, FTP, legacy SMB, cleartext management |
| `default_or_weak_credentials` | Default, anonymous or absent authentication |
| `misconfiguration` | Directory listing, debug endpoints, exposed panels, missing headers |
| `exposed_admin_service` | An administrative or datastore port observed open |
| `information_disclosure` | Version, banner and diagnostic leakage |
| `unowned_asset` | An asset with no `owner_email` |
| `unclassified_asset` | An asset with no `environment` and no `data_classification` |
| `stale_asset` | An asset the registry still carries but scans no longer see |
| `unassessable_software` | Installed packages the advisory matcher returned `unknown` for |

A control names the signals that fail it — either **any-of** (`signals`) or a
**conjunction** (`combinations`, every signal in the group on the *same* piece of
evidence) — and a `severity_floor` below which a finding is evidence but not a
failure — PCI DSS 6.3.3 is written about critical
and high vulnerabilities, and a control that went red on an informational
banner would be red in every tenant forever and therefore read by nobody.

The conjunctions are not a refinement, they are what keeps the page usable.
PCI DSS 1.2.1, CIS 4.6 and ISO A.8.20 are written about an administrative
service *reachable from an untrusted network*; failing them on any open SSH port
would make them red in every estate that exists. PCI 11.3.2 is about external
scanning, and without the conjunction it is an exact duplicate of 11.3.1. Note
that a public IP address is **not** an exposure observation (see #171): the
pairing needs `network_exposure=external`, which comes from the finding or from
an operator's `exposure_level` decision.

Three statuses:

* **failed** — at least one piece of evidence at or above the floor;
* **passed** — the control's data source exists and nothing failed it;
* **not assessed** — the data source does not exist in this tenant (no assets,
  no endpoint inventory, no findings *at all*). Excluded from the score, so an
  empty estate scores nothing rather than 100%. A tenant whose findings have all
  been closed is assessed and passing, not unassessed: it was looked at.
  Reports label this **No source data**. It is a missing table, not a regulator
  verdict, and the reason names the table (`no vulnerability records`, `no
  assets in this tenant's registry`, `no endpoint software inventory`).

Only **open** findings count. A closed finding is evidence that the control
worked. **Accepted risk** (a live `exception_until`) is reported per control as
`accepted_count` but does not fail it: the framework's own risk-acceptance
process is what covers it, and hiding the acceptance would be worse than either.

### Frameworks

| Framework | Catalogue covers | Deliberately excluded |
|---|---|---|
| PCI DSS 4.0 | 1.2.1, 2.2.4, 2.2.7, 4.2.1, 6.3.3, 6.4.1, 8.3.1, 11.3.1, 11.3.2, 12.5.1 | Cardholder-data scoping, segmentation testing, policy and personnel requirements |
| CIS Controls v8 | 1.1, 2.1, 3.10, 4.1, 4.6, 5.2, 7.1, 7.3, 7.7, 12.2, 13.1 | Data recovery, awareness, incident response, penetration testing |
| ISO/IEC 27001:2022 | A.5.9, A.5.10, A.8.5, A.8.8, A.8.9, A.8.19, A.8.20, A.8.21, A.8.23, A.8.24 | Organizational, people and physical controls (A.5 beyond inventory, A.6, A.7) |
| ФСТЭК № 117 (ГИС), 2025 + МД 12.04.2026 | КК, КК-протоколы, КУ, КУ-эксплуатация, КУ-сроки, КО, ОД, ПК, ИАФ.3, МСЭ.3, МСЭ.4, ЗКС.1, ЗКС.1-протокол, ЗКУ.2 | Protection classes, threat modelling, documentation, ГосСОПКА, physical protection, organisational measures |
| ФСТЭК № 21 (ИСПДн), 2013 | ИАФ.4, УПД.3, УПД.13, ОПС.3, АНЗ.1, АНЗ.1-эксплуатация, АНЗ.2–АНЗ.5, ЗИС.3, ЗИС.3-протокол, ЗИС.17 | Protection level (УЗ-1…УЗ-4), base-set selection, the operator's 152-ФЗ duties (consent, localisation, Roskomnadzor), organisational measures |
| ФСТЭК № 239 (КИИ), 2017 | АУД.1, АУД.1-классификация, АУД.2, АУД.2-эксплуатация, ОПО.4, УКФ.3, ИАФ.4, ИАФ.7, УПД.13, ЗИС.2, ЗИС.8, ЗИС.19, ЗИС.19-протокол | Significance category, base set by category, ГосСОПКА, incident response, organisational measures |
| 187-ФЗ (КИИ), 2017 | КИИ.ИНВ, КИИ.ИНВ-владелец, КИИ.ИНВ-классификация, КИИ.УЯЗ, КИИ.УЯЗ-эксплуатация, КИИ.СРОКИ, КИИ.ОПО, КИИ.УКФ, КИИ.КОНФ, КИИ.КОНФ-раскрытие, КИИ.ИАФ, КИИ.ИАФ-передача, КИИ.СЕТЬ, КИИ.КАНАЛЫ, КИИ.КАНАЛЫ-протокол, КИИ.УДАЛ | Significance categorisation (127-ПП), threat model, ГосСОПКА, organisational measures. `КИИ.*` are this catalogue's labels, not measure codes from orders 235 or 239 |
| ГОСТ Р 57580.1-2017 | ИУ.1, ИУ.1-владелец, ИУ.1-классификация, СМЭ.3, ЗВС.1, ЗВС.1-протокол, ЦЗИ.2, ЦЗИ.4, ЦЗИ.4-эксплуатация, ЦЗИ.5, ЦЗИ.6, ЦЗИ.6-эксплуатация, ЦЗИ.7, ЦЗИ.7-раскрытие, ЦЗИ.8, ЦЗИ.9 | Protection level (1–3), security contours, organisational (О/Н) measures, conformity assessment under ГОСТ Р 57580.2 |

### The Russian catalogues

Five catalogues cover the Russian regulators over the *same* signals: FSTEC
order 117 (state information systems; in force since 1 March 2026 in place of
order 17, with the measure codes of the methodological document of
12 April 2026), FSTEC order 21 (personal data under 152-ФЗ), FSTEC order 239
(significant critical-information-infrastructure objects under 187-ФЗ),
Federal Law 187-ФЗ (technical security measures for CII, linking orders 235 and 239) and
ГОСТ Р 57580.1-2017 (financial organisations, applied through the Bank of
Russia's regulations). Measure codes and titles are the regulators' own, in
Russian — an auditor looks for «АНЗ.1», not for a translation of it — with three
exceptions said out loud: the long ГОСТ measure texts are shortened to a title,
«КУ-сроки» is this platform's split of order 117's «КУ» into the open
vulnerabilities and the missed windows, not a code in the document, and
`КИИ.*` on the 187-ФЗ catalogue are the same kind of platform label. Order
117's `КК`, `КУ`, `КО`, `ОД` and `ПК` are the same kind of label for paragraphs
of the order, not measure codes from the methodological document's appendix.
Reports print `citation` (the paragraph or measure) in the normative-ref
column and keep the catalogue label in its own column, so a leadership pack
cannot present `КИИ.ИНВ` or `КУ-сроки` as a regulator requirement. Every
scope note says what the catalogue leaves out, which is most of each document:
protection classes and levels, threat modelling, ГосСОПКА, documentation and
every organisational measure.

What makes them Russian rather than a retitled ISO is the clock. FSTEC's
vulnerability-management guidance of 17 May 2023 sets remediation windows by
criticality level — **24 hours** for critical, **7 days** for high, **4 weeks**
for medium, **4 months** for low, counted from identification — and the 2026
methodological document under order 117 defers to the same. Those are the
regulator's figures, not the tenant's, so the controls written about timely
remediation (117 КУ-сроки, 21 АНЗ.2, 239 ОПО.4, ГОСТ ЦЗИ.8) use
`overdue_fstec_window`, computed from `sla_started_at` against those figures.
A tenant that gave itself 30 days for a critical finding is inside its SLA and
outside the regulator's window two days after discovery, and an audit page for
a Russian regulator has to say the second thing. Order 117 separates the two
clocks by measure — КУ-сроки is the regulator's, КО (updates per the
operator's internal regulation) is the tenant's SLA alone — while 21 АНЗ.2,
239 ОПО.4 and ГОСТ ЦЗИ.8 are written about "оперативное" installation and
fail on either clock. 187-ФЗ splits the clocks the same way as order 117:
КИИ.СРОКИ is the regulator's window, КИИ.ОПО is the tenant's deadline, and
КИИ.УКФ (УКФ.3) is endpoint software, assessed only from an endpoint inventory.
The "known vulnerabilities" half reads the same in all
four (117 КУ, 21 АНЗ.1, 239 АУД.2, ГОСТ ЦЗИ.6): open critical and high CVEs,
with the known-exploited half split into its own control next to each
(`КУ-эксплуатация`, `АНЗ.1-эксплуатация`, `АУД.2-эксплуатация`,
`ЦЗИ.6-эксплуатация`), so an auditor opening the four pages in a row gets
one answer to "do you remediate", not four.

Each of the five Russian catalogues follows the same granularity rule as the
PCI one: one control is one observable statement. A measure that watched two
different observations through an any-of — configuration *or* a cleartext
protocol, an open CVE *or* a known-exploited one — is split in two, the parent
keeping its id and the tail taking the second signal, so an open CVE never
paints the known-exploitation control red and vice versa. A failed control
carries a Russian **recommendation** built from the signals that actually
failed it (close the finding, drop the exposure, fill in the owner); it is
empty at `passed` and `not_assessed`, and it never says «приведите систему в
соответствие приказу» — the platform does not certify compliance with any
document, and the recommendation is not an attestation. The console and the
report show the Russian statuses «Соответствует» / «Не соответствует» /
«Не оценено» for these five catalogues; PCI, CIS and ISO keep Pass / Fail /
No source data.

Accepted risk (a live `exception_until`) is treated on the regulator's clock
exactly as on the tenant's: reported per control as `accepted_count`, not a
failure. FSTEC's guidance names compensating measures as a remediation method
beside patching, and a documented, expiring acceptance with an approver is the
platform's record of one. The consequence is real and should be read with the
risk register: a tenant can move a finding out of the regulator's window by
accepting it, and the register says who approved that and whether they
approved their own request.

Two caveats travel with the window. The guidance grades vulnerabilities by
FSTEC's own criticality method (28 October 2022), which weighs exploitability
and exposure as well as CVSS; this platform's CVSS-derived severity stands in
for it, and a finding with `unknown` severity has no window rather than a
guessed one. БДУ ФСТЭК identity is enrichment only: an observed CVE can carry
its `BDU:*` identifiers, while a BDU-only record is not promoted to a finding.

The personal-data catalogue remains a technical-evidence mapping for FSTEC
order 21. It is not a claim that scanner evidence establishes the operator's
broader 152-ФЗ compliance.

`coverage_score` is the share of **assessed** controls that pass. It is not a
percentage of the standard, and the API returns the framework's `scope_note`
alongside it so a console or a report cannot present it as one.

Only **open** findings are assessed, so a finding closed as a false positive
leaves the evidence base and can turn a failing control green. That is intended
— a verdict says the finding was never real, and the evidence it stood for was
never evidence — and the score is **not** docked for it, because penalising a
tenant for correcting its own evidence is exactly the incentive the verdict
exists to remove. What travels with the posture instead is
`suppressed_findings`: how many findings an unexpired verdict is currently
holding out of the assessment. It is on the console beside the evidence base and
in every generated report, so a pass earned by fixing and a pass earned by
marking can be told apart by the person reading the page. The verdicts
themselves — who made them, on what evidence, and when they expire — are in
`vulnerability_events` and on the adoption page's Noise block.

### БДУ ФСТЭК provenance

With the BDU overlay enabled, an already observed CVE carries matching
`BDU:*` identifiers plus source date/SHA-256. The full BDU dump is opt-in.
Records that have no CVE are counted in feed provenance but are not turned
into findings: the affected-version prose is not treated as a reliable
machine constraint.

### 152-ФЗ scope decision

There is deliberately no standalone automatic 152-ФЗ pass/fail score.
The law spans legal, organisational and technical measures, while this
engine can only attest to technical evidence it actually observes. Technical
measures for personal-data information systems are represented through the
FSTEC order 21 catalogue. Organisations may import their own 152-ФЗ control
numbering, but the importer only permits the existing closed technical-signal
vocabulary; policy/legal requirements cannot be made auto-passing.

### API

| Route | Role | Purpose |
|---|---|---|
| `GET /api/compliance/frameworks` | viewer | Catalogue list with scope notes |
| `GET /api/compliance/{framework_id}` | viewer | Posture: per-control status, counts, sample evidence |
| `GET /api/compliance/{framework_id}/controls/{control_id}` | viewer | Every piece of evidence behind one control |
| `POST /api/compliance/{framework_id}/evidence-package` | operator | Freeze full evidence + definition + provenance into a signed JSON report artifact |

A platform admin gets **no** cross-tenant view here, unlike the vulnerability
lists: a control status is a statement about one organisation's estate, and
merging three customers' findings would produce a number true of nobody.

---

## Report factory

### What a report is

`api/services/reports/content.py` builds a plain dict; the renderers
(`render.py`) turn it into PDF, HTML, JSON, CSV or XLSX. The JSON export is therefore *the
same report* as the PDF rather than a second implementation of it — an MSSP
piping JSON into its own portal and a customer reading the attached PDF must not
be able to reach different conclusions about the same month.

Three kinds:

| Kind | Sections | For |
|---|---|---|
| `executive` | KPIs, risk trend, severity, SLA, accepted risk, compliance scores | The customer's management report |
| `technical` | KPIs, severity, top findings, asset coverage | The team doing the work |
| `compliance` | KPIs, accepted risk, plus the full control table for one framework | The auditor |

The `risk_acceptance` section is the register from
[#348](https://github.com/onixus/Shapoclyack/issues/348): how many acceptances
are in force, how many lapsed inside the reporting period, how many were
approved by the person who asked for them, and up to 25 of them with the owner,
the approver and the expiry. It is on by default in the two kinds somebody
signs off, because an executive summary that reports 12 breaches without saying
that 30 findings are deliberately exempt from being counted is a flattering
number. The full list is `GET /api/vulnerabilities/risk-register?format=csv` —
a PDF with two hundred rows in it is not read.

An executive report carries every framework's score but no control tables; only
a compliance report carries the tables. A thirty-page control appendix on a
two-page summary is how a report stops being read.

Every number comes from the tracked-finding tables, the asset registry and the
compliance engine — never from a run directory. A report about a quarter has to
render after that quarter's runs were pruned by retention.

### CSV and XLSX

`format: "csv"` and `"xlsx"` ([#355](https://github.com/onixus/Shapoclyack/issues/355)) render the same body as flat tables
(`api/services/reports/spreadsheet.py`): Report, KPIs, Severity, SLA, Trend,
Findings, Assets, Risk acceptance and one table per compliance framework, for
the sections the template switches on. The XLSX gives each table its own
worksheet with a bold, frozen header row and keeps numbers numeric; the CSV
prints the tables one after another, each introduced by a one-cell heading row
and separated by a blank row, UTF-8 with a BOM so Excel reads Cyrillic control
titles correctly. Both are written with the standard library: no spreadsheet
dependency was added.

**Formula injection.** A cell whose text starts with `=`, `+`, `-`, `@`, a tab or
a carriage return is a formula to Excel, and finding titles, banners and asset
names are attacker-influenced. Every such string cell gets a leading apostrophe
(`'=1+1` displays as text) in both formats. The apostrophe is visible in the
CSV text; numbers are never altered, and the XLSX never contains a formula
element, so the escape there is a second lock.

### Fonts

The PDF renderer sets text in DejaVu Sans when the host has it and in fpdf2's
core fonts otherwise. The core fonts are Latin-1 only, and the Russian
catalogues put Cyrillic measure codes on every line of a compliance report —
«АУД.2» rendered as «???.2» is a report an auditor cannot use — so the API and
all-in-one images install Debian's `fonts-dejavu-core`, and the renderer looks
in the places that package (and its Fedora and Arch equivalents) puts the
files. A host with none of them still renders, with a replacement character
for every glyph the core fonts lack: the same behaviour as before, and the
reason a missing font is not a failed report. The scan artifact `summary.pdf`
(`scanner/pipeline/pdf_report.py`) uses the same face and the same fallback,
so Russian control titles are not replaced with `?` when DejaVu is installed.
The scan summary itself is Russian: template, severity and known finding
titles. The findings column is the site (`name:port`, address in parentheses),
not the address clipped to 22 characters with the scanned name only in a
footnote. The reports list offers the file only when `summary.pdf` is present
(`has_pdf`). HTML and JSON are unaffected.

### Branding

One row per tenant (`PUT /api/reports/branding`, admin): organisation name,
primary and accent colour, a base64 PNG logo, footer text, contact email. The
logo is stored as bytes rather than a path or a URL — a path stops resolving on
whichever replica renders, and a URL would make the renderer fetch from the
network at render time, which is an SSRF sink reached by editing a settings
field. Colours and the PNG magic number are validated on write, so a mistake
fails the operator's request rather than the 03:00 render on the first of the
month.

### Templates, schedules and delivery

* **Templates** (`/api/reports/templates`, read `viewer`, write `operator`) —
  kind, framework, and per-section switches. A switch works in both directions:
  turning `top_findings` on in an executive template renders it. Deleting a
  template a schedule still points at is refused with `409` — the row cascades,
  so an operator would otherwise silently destroy an admin's recurring customer
  delivery; delete the schedule first.
* **Schedules** (`/api/reports/schedules`, **admin**) — a cron expression in
  UTC, an output format, and recipients. Admin because a schedule sends this
  tenant's findings to an address outside the installation on a recurring
  basis; the same bar webhook subscriptions use.
* **Delivery** — `email` through the configured SMTP relay with the report
  attached, `s3` ([#355](https://github.com/onixus/Shapoclyack/issues/355); below), or `webhook` through the same SSRF-validated, DNS-pinned,
  no-redirect wire the event webhooks use. The target is re-validated on every
  send: a hostname that resolved publicly when the schedule was written can
  resolve to link-local by the time it fires. When `OCTO_REPORT_SMTP_STARTTLS`
  is on and the relay refuses it, the message is **not sent** and the recipient's
  entry says why: continuing would put the relay password and the customer's
  whole vulnerability report on the wire in cleartext. An installation whose
  relay genuinely cannot do TLS sets the flag to `false` and owns that.

**S3** (`{"transport": "s3", "target": "s3://bucket/folder"}`) writes the report
and its manifest to `<tenant_id>/<folder>/<report_id>.<ext>` and
`.manifest.json` through the artifact store's S3 client: the same endpoint and
credentials (`OCTO_ARTIFACT_S3_*`), a different bucket. The **tenant id always
leads the key**: the folder in the target is only a sub-folder of the owning
tenant's own area, so a target such as `s3://shared/other-tenant` writes to
`<tenant>/other-tenant/...`, never into the other tenant's subtree. Because the
credentials are the platform's, the bucket must be listed in
`OCTO_REPORT_S3_BUCKETS` (empty, the default, switches the transport off) and can
never be the artifact store's own bucket, and the platform must have credentials
for it: `OCTO_ARTIFACT_BACKEND=s3`, or explicit `OCTO_ARTIFACT_S3_ACCESS_KEY_ID` /
`OCTO_ARTIFACT_S3_SECRET_ACCESS_KEY` -- on a local artifact backend without them
the transport is refused rather than falling back to whatever ambient AWS
credentials the pod has. A schedule naming anything else is refused when written
and again when it fires. The S3 package is report plus manifest: if the manifest is missing the
recipient's entry is `failed` and nothing is written. A manifest is signed once,
when the report is generated, and never regenerated afterwards -- re-signing
whatever is in the store at delivery time would vouch for a swapped report. **SFTP is not implemented**: it needs an SSH client library
the platform does not ship, and is tracked on #355.

In a `PATCH`, a `null` field means "leave it alone". Clearing recipients is
`[]`, which is a thing an operator can mean; `null` is what a form sends for a
field it did not touch, and treating it as "deliver to nobody" would silently
mute a customer's report.

Each generated report records **one delivery entry per recipient** — transport,
target, status, error. "Sent" is not true when three of four bounced, and the
one that did not arrive is exactly the one somebody has to be told about.

### The dispatcher

`api/services/reports/dispatcher.py` is the scan-schedule dispatcher's twin: a
daemon thread in every replica, a Postgres advisory lock so only one acts, a
poll interval, a crash-restart loop.

One difference matters. The scan dispatcher relies on job idempotency keys to
make a brief double-run harmless; there is no equivalent for a report, because
the same PDF cannot be un-sent to a customer. So the schedule's `next_run_at` is
advanced **before** the render, in its own transaction. A replica that dies
mid-render skips that occurrence rather than repeating it — a customer noticing
a missing monthly report is a support ticket, while a customer receiving two
contradictory ones is a trust problem.

A failed render is recorded as a `failed` report row with the error on it, and
the schedule still advances. Leaving `next_run_at` in the past would retry every
tick: a report per poll interval, to every recipient, for as long as the failure
lasts.

### Storage and retention

Rendered bytes live under `output_dir/reports/<tenant>/<report_id>.<ext>`; the
row keeps a path relative to `output_dir`. The download endpoint **re-derives**
the path from the row's tenant, id and format rather than trusting the stored
string — a value read from the database and joined onto a directory is how a
path traversal reaches a file server.

`OCTO_REPORT_RETENTION_DAYS` (default 365) prunes old reports and their files
from the dispatcher's hourly sweep. A year, because "the quarterly report you
sent in March" is a thing customers ask for and the scan-retention window would
not cover it.

### Hash manifest and signature

Every generated report gets a manifest beside it,
`reports/<tenant>/<report_id>.manifest.json` (`api/services/reports/manifest.py`):
the SHA-256 and size of each file in the package, signed with Ed25519. It is the
same envelope and the same key as the signed compliance evidence packages
below, so `OCTO_EVIDENCE_SIGNING_KEY` signs both and one `key_id` is pinned for
both; the payload is told apart by `kind: "report-manifest"`. The private key is
the operator's secret (a Kubernetes Secret, not a database column); this
feature stores nothing secret. Signing is fail-soft:

* with **no key configured** the manifest is still written, unsigned, and
  verification answers `unsigned` -- never `valid`;
* a manifest that cannot be written does not fail the report; verification then
  answers `missing`.

`GET /api/reports/{id}/verify` re-reads the report from the store, re-hashes it
and checks the signature. The key embedded in a manifest is whatever its signer
put there, so the signature alone proves nothing: someone who can write to the
store could swap the report and sign a matching manifest with their own key.
`valid` therefore requires the signer to be **this installation's current key**.
`status` is:

* `valid` -- signed by this installation's key, every file matches, and the
  manifest names this report and tenant;
* `valid_with_supplied_key` -- as above, but signed by an older key the caller
  named with `?expected_key_id=` (after a rotation). A supplied id never yields
  plain `valid`;
* `unsigned` -- hashes match, nothing vouches for the manifest, and this
  installation has no signing key either. On an installation that *does* have a
  key, an unsigned manifest is `untrusted` (written before the key was set, or
  its signature was removed);
* `untrusted` -- intact but signed by a key nobody here vouches for, or no key
  is configured on this installation to compare with;
* `tampered` -- a file, the manifest or the signature changed, the manifest lists
  no files, or it belongs to another report or tenant. Wins over `untrusted`;
* `missing` -- no manifest, or the report object is gone.

`key_matches_installation` says whether the signing key is the current one.
The manifest's `payload.kind` (`report-manifest`) is part of the signed bytes and
is checked by the verifier: a manifest is not accepted as a compliance evidence
package or the other way round. Offline, without the platform:

```bash
curl -H "Authorization: Bearer $TOKEN" -o rpt.manifest.json \
  "$API/api/reports/$RID/manifest"
python3 scripts/verify-compliance-evidence.py rpt.manifest.json \
  --kind report-manifest --key-id "$TRUSTED_KEY_ID"
sha256sum "$RID".pdf   # compare with payload.files[].sha256
```

Delivery to S3 carries the manifest with the report; email and webhook deliver
the report alone (the manifest is one `GET` away). Not done: key rotation tooling (a
report signed with a retired key reads `key_matches_installation: false`; there
is no list of previous keys, so `?expected_key_id=` names one old key per request
and the old key ids have to be kept in the trusted record), per-tenant keys, and a
detached PGP/cosign signature.

### API

| Route | Role | Purpose |
|---|---|---|
| `GET/PUT /api/reports/branding` | viewer / **admin** | Per-tenant report identity |
| `GET/POST /api/reports/templates`, `PATCH`/`DELETE /{id}` | viewer / operator | Report definitions |
| `GET/POST /api/reports/schedules`, `PATCH`/`DELETE /{id}` | viewer / **admin** | Cron delivery |
| `POST /api/reports/generate` | operator | Render one now, from a template or ad hoc |
| `GET /api/reports`, `GET /{id}` | viewer | Generated reports and their delivery trail |
| `GET /api/reports/{id}/download` | viewer | The bytes |
| `GET /api/reports/{id}/manifest` | viewer | The signed hash manifest (JSON) |
| `GET /api/reports/{id}/verify` | viewer | Re-hash the stored report and check the manifest signature against this installation's key; optional `?expected_key_id=` names an older key |
| `DELETE /api/reports/{id}` | operator | Remove a report and its file |

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OCTO_REPORTS_ENABLED` | `true` | Register `/api/reports`. Off means no report API at all |
| `OCTO_REPORT_DISPATCH_ENABLED` | `true` | Run the scheduled-report loop in *this* replica |
| `OCTO_REPORT_DISPATCH_INTERVAL_SECONDS` | `60` | Poll interval for due schedules (floored at 5) |
| `OCTO_REPORT_RETENTION_DAYS` | `365` | Age past which generated reports and their files are pruned; `0` keeps them |
| `OCTO_REPORT_SMTP_HOST` | *(empty)* | Relay for emailed reports. Empty means email recipients are recorded as `skipped`, with the reason |
| `OCTO_REPORT_SMTP_PORT` | `25` | Relay port |
| `OCTO_REPORT_SMTP_FROM` | *(empty)* | Envelope sender; required alongside the host |
| `OCTO_REPORT_SMTP_USERNAME` / `OCTO_REPORT_SMTP_PASSWORD` | *(empty)* | Relay credentials; login is attempted only when a username is set |
| `OCTO_REPORT_SMTP_STARTTLS` | `true` | Require an encrypted connection. A relay that refuses fails that recipient rather than downgrading to cleartext |
| `OCTO_REPORT_SMTP_TIMEOUT_SECONDS` | `20` | Per-message budget |
| `OCTO_REPORT_S3_BUCKETS` | *(empty)* | Comma-separated buckets a schedule may deliver to with `s3://bucket/folder` (keys are `<tenant>/<folder>/...`). Empty switches the S3 transport off. The artifact store's own bucket is always refused; needs `OCTO_ARTIFACT_BACKEND=s3` or explicit `OCTO_ARTIFACT_S3_ACCESS_KEY_ID`/`..._SECRET_ACCESS_KEY` |
| `OCTO_EVIDENCE_SIGNING_KEY` | *(unset)* | Dedicated 32-byte Ed25519 private seed (base64/hex) required only to create signed compliance evidence packages |

The report relay is deliberately separate from the scanner's alert SMTP
(`OCTO_SMTP_*`, [operations.md](operations.md)): an alert goes to an operations
channel and a report goes to a customer, and one installation routinely needs
different senders for the two.

---

## Signed evidence packages

An operator can freeze current evidence with
`POST /api/compliance/{framework_id}/evidence-package`. It is stored as a
`GeneratedReport` JSON artifact, so the normal tenant isolation, S3/local
storage, retention, legal-hold and download paths apply.

The signed payload contains the exact built-in/custom framework definition
and SHA-256, every matching evidence item for every control (not the UI's
sample), accepted-risk counts, BDU identities and enrichment provenance.
Set `OCTO_EVIDENCE_SIGNING_KEY` to a dedicated 32-byte Ed25519 private seed.
The package embeds its public key and `key_id` (the full SHA-256 fingerprint,
64 hex characters); archive verifiers should pin that `key_id` through a
separate trusted channel. The verifier is one file that needs only Python and
the `cryptography` package, not the platform:

```bash
TRUSTED_KEY_ID="REPLACE_WITH_INDEPENDENTLY_VERIFIED_KEY_ID"
python3 scripts/verify-compliance-evidence.py evidence.json --key-id "$TRUSTED_KEY_ID"
```

The same script verifies a report manifest with `--kind report-manifest`; the
kind is inside the signed payload and each side refuses the other's documents.

---

## What is not here

* **No control ownership or remediation plan per control.** Findings have
  owners; controls do not.