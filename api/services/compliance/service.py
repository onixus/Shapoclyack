"""Compliance posture: control status computed from the tenant's own evidence.

One pass over the tenant's open findings and its asset registry, classified
into signals (``signals.py``) and folded onto the control catalogues
(``frameworks.py``). The pass is shared across every framework in a
single-framework request too, because the expensive part is the query, not the
fold, and because two frameworks disagreeing about the same estate would be a
bug that only appears under load.

**Only open findings count.** A closed finding is evidence that the control
worked, not that it is failing, and a control that stayed red after the fix was
verified would train operators to ignore the page. Accepted risk
(``exception_until`` in the future) is likewise not a failure — it is a
documented decision the framework's own risk-acceptance process covers — but it
is reported separately per control so an auditor can see what was accepted
rather than fixed.

**A false-positive verdict also removes a finding from this pass**, because it
closes it, and that is intended: a verdict says the finding was never real, so
the evidence it represented was never evidence. It does mean a control can pass
because noise was marked rather than because the estate was fixed, and the score
is identical either way. The score is deliberately *not* adjusted for it —
docking a tenant for correcting its own evidence would put the incentive back on
leaving noise open, which is the incentive the verdict exists to remove — but
``suppressed_findings`` travels beside the score so the pass can be read
together with what it was built on. Every other guardrail on the verdict (tenant
``admin``, a mandatory reason and expiry, the audit trail, the escalation
override) constrains who may make one and for how long; none of them is visible
at the point somebody reads a compliance page, and that reader is the one who
most needs to be able to tell the two kinds of pass apart.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select

from api.db import models
from api.db.engine import get_session
from api.services import bdu_fstec
from api.services import vuln_states
from api.services import vulnerabilities as vulns_service
from api.services.compliance import frameworks as catalog
from api.services.compliance import registry
from api.services.compliance import signals as sig
from api.settings import Settings
from scanner.pipeline.report import SEVERITY_ORDER

PASSED = "passed"
FAILED = "failed"
NOT_ASSESSED = "not_assessed"

# How many example findings a control carries in the summary. The full list is
# behind the per-control endpoint; a summary that inlined 4,000 findings would
# be the reason nobody opens the page.
_EVIDENCE_SAMPLE = 5


def _now() -> datetime:
    return datetime.now(UTC)


def _meets_floor(severity: str | None, floor: str) -> bool:
    return SEVERITY_ORDER.get(str(severity or "unknown"), 0) >= SEVERITY_ORDER.get(floor, 0)


class _Evidence:
    """A finding or asset that raised signals, kept in the shape the API returns."""

    __slots__ = ("kind", "ref_id", "label", "severity", "detail", "signals", "accepted", "cve", "bdu_ids")

    def __init__(
        self,
        *,
        kind: str,
        ref_id: str,
        label: str,
        severity: str,
        detail: str,
        signals: set[str],
        accepted: bool = False,
        cve: str | None = None,
        bdu_ids: list[str] | None = None,
    ) -> None:
        self.kind = kind
        self.ref_id = ref_id
        self.label = label
        self.severity = severity
        self.detail = detail
        self.signals = signals
        self.accepted = accepted
        self.cve = cve
        self.bdu_ids = list(bdu_ids or [])

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ref_id": self.ref_id,
            "label": self.label,
            "severity": self.severity,
            "detail": self.detail,
            "signals": sorted(self.signals),
            "cve": self.cve,
            "bdu_ids": list(self.bdu_ids),
            "accepted": self.accepted,
        }


def _collect_evidence(settings: Settings, tenant_id: str | None) -> dict[str, Any]:
    """Every fact the catalogues can be folded over, gathered once."""

    now = _now()
    # ``sla_state`` compares against the naive-UTC clock the vulnerability
    # module normalises everything to; handing it an aware datetime is a
    # TypeError on the first finding with a deadline.
    sla_now = now.replace(tzinfo=None)
    vuln_filters: list[Any] = []
    asset_filters: list[Any] = []
    if tenant_id:
        vuln_filters.append(models.Vulnerability.tenant_id == tenant_id)
        asset_filters.append(models.Asset.tenant_id == tenant_id)

    evidence: list[_Evidence] = []
    bdu_dataset = bdu_fstec.snapshot()
    bdu_info = bdu_fstec.dataset_info(bdu_dataset)
    with get_session(settings.postgres_url) as session:
        # Only open findings are loaded, and the filter is in SQL rather than in
        # the loop below: at 50,000 assets a compliance page that pulled every
        # closed finding of every year into Python would be the slowest read in
        # the product, and it is re-read on every framework switch.
        rows = session.execute(
            select(
                models.Vulnerability.vuln_id,
                models.Vulnerability.title,
                models.Vulnerability.cve,
                models.Vulnerability.script_id,
                models.Vulnerability.port,
                models.Vulnerability.severity,
                models.Vulnerability.state,
                models.Vulnerability.in_kev,
                models.Vulnerability.network_exposure,
                models.Vulnerability.due_at,
                models.Vulnerability.exception_until,
                models.Vulnerability.sla_started_at,
                models.Vulnerability.asset_id,
            ).where(*vuln_filters, models.Vulnerability.state.in_(sorted(vuln_states.ACTIVE)))
        ).all()
        # Source availability is about the tenant having findings at all, not
        # about having open ones — an estate whose findings were all closed has
        # been assessed, and reporting every finding-based control as
        # "not assessed" there would read as "we never looked".
        findings_exist = (
            session.execute(
                select(func.count()).select_from(models.Vulnerability).where(*vuln_filters)
            ).scalar()
            or 0
        )
        # Findings a false-positive verdict is currently holding out of the
        # active population — which is to say, out of the read above and out of
        # every control assessed from it. The score is deliberately *not*
        # adjusted for them: a verdict that a finding was never real is a
        # correction to the evidence, and docking the score for making it would
        # put the incentive back where this feature exists to take it from.
        # But a control that passes because noise was marked and one that
        # passes because the estate was fixed are the same number here, and the
        # person reading a compliance page is the person who most needs to be
        # able to tell them apart. So the count travels beside the score.
        suppressed_findings = (
            session.execute(
                select(func.count())
                .select_from(models.Vulnerability)
                .where(
                    *vuln_filters,
                    models.Vulnerability.state == vuln_states.CLOSED,
                    models.Vulnerability.closure_reason == vulns_service.FALSE_POSITIVE,
                    models.Vulnerability.fp_suppress_until > sla_now,
                )
            ).scalar()
            or 0
        )

        assets = session.execute(
            select(
                models.Asset.asset_id,
                models.Asset.status,
                models.Asset.owner_email,
                models.Asset.environment,
                models.Asset.data_classification,
            ).where(*asset_filters)
        ).all()

        endpoint_filters = (
            [models.SoftwareCveMatch.tenant_id == tenant_id] if tenant_id else []
        )
        endpoint_rows = session.execute(
            select(models.SoftwareCveMatch.status, func.count())
            .where(*endpoint_filters)
            .group_by(models.SoftwareCveMatch.status)
        ).all()

    open_findings = len(rows)
    for row in rows:
        (
            vuln_id,
            title,
            cve,
            script_id,
            port,
            severity,
            state,
            in_kev,
            exposure,
            due_at,
            exception_until,
            sla_started_at,
            asset_id,
        ) = row
        finding = {
            "title": title,
            "cve": cve,
            "script_id": script_id,
            "port": port,
            "in_kev": in_kev,
            "network_exposure": exposure,
        }
        reading = vulns_service.sla_state(
            {"state": state, "due_at": due_at, "exception_until": exception_until},
            now=sla_now,
        )
        # The Russian catalogues are written about the regulator's remediation
        # window, not the tenant's SLA. The two clocks start together
        # (``sla_started_at``) and diverge only in how long they run.
        raised = sig.classify_finding(
            finding,
            sla_reading=reading,
            fstec_overdue=sig.fstec_window_exceeded(severity, sla_started_at, now=sla_now),
        )
        if not raised:
            continue
        evidence.append(
            _Evidence(
                kind="finding",
                ref_id=str(vuln_id),
                label=str(title or cve or script_id or vuln_id),
                severity=str(severity or "unknown"),
                detail=f"asset {asset_id}" + (f", port {port}" if port else ""),
                signals=raised,
                accepted=reading == "accepted",
                cve=str(cve) if cve else None,
                bdu_ids=bdu_fstec.lookup(
                    str(cve) if cve else None,
                    dataset=bdu_dataset,
                )["bdu_ids"],
            )
        )

    for asset_id, status, owner_email, environment, data_classification in assets:
        raised = sig.classify_asset(
            {
                "status": status,
                "owner_email": owner_email,
                "environment": environment,
                "data_classification": data_classification,
            }
        )
        if not raised:
            continue
        evidence.append(
            _Evidence(
                kind="asset",
                ref_id=str(asset_id),
                label=str(asset_id),
                # An asset-context gap has no severity of its own. "medium"
                # rather than "unknown" so a control with a severity floor
                # still sees it, and never "critical" so it cannot outrank a
                # real finding in a sorted evidence list.
                severity="medium",
                detail=f"status {status}",
                signals=raised,
            )
        )

    endpoint_counts = {str(status): int(count) for status, count in endpoint_rows}
    unassessable = endpoint_counts.get("unknown", 0)
    if unassessable:
        evidence.append(
            _Evidence(
                kind="software",
                ref_id="endpoint-inventory",
                label=f"{unassessable} installed packages could not be assessed",
                severity="medium",
                detail="software→CVE matcher reported status=unknown",
                signals={sig.UNASSESSABLE_SOFTWARE},
            )
        )

    available = {catalog.SOURCE_FINDINGS} if findings_exist else set()
    if assets:
        available.add(catalog.SOURCE_ASSETS)
    if endpoint_counts:
        available.add(catalog.SOURCE_ENDPOINT_INVENTORY)

    return {
        "evidence": evidence,
        "available_sources": available,
        "asset_count": len(assets),
        "open_findings": open_findings,
        "suppressed_findings": suppressed_findings,
        "generated_at": now,
        "evidence_provenance": {"bdu_fstec": bdu_info},
    }


_MISSING_SOURCE = {
    catalog.SOURCE_FINDINGS: (
        "no vulnerability records in this tenant; an empty register is not a pass"
    ),
    catalog.SOURCE_ASSETS: "no assets in this tenant's registry",
    catalog.SOURCE_ENDPOINT_INVENTORY: "no endpoint software inventory in this tenant",
}


def _missing_source_reason(missing: set[str]) -> str:
    """Name the empty table. This is not a regulator verdict."""

    return "; ".join(
        _MISSING_SOURCE.get(name, f"no {name} data in this tenant") for name in sorted(missing)
    )


def _recommendation(control: catalog.Control, failing: list[_Evidence]) -> str:
    """What removes the observation that failed this control, in Russian.

    Built from the signals that actually fired on the failing evidence — not
    the control's whole vocabulary — in ``SIGNALS`` order, at most three
    paragraphs with a count of the rest. It says which observation to remove
    (close the finding, drop the exposure, fill in the owner); it never says
    «приведите систему в соответствие приказу», because the platform does not
    certify compliance with any document. A passed or not-assessed control
    returns the empty string: the empty field *is* «не требуется».
    """

    if not failing:
        # No failing evidence, no recommendation — a custom override included:
        # at passed there is nothing to remediate.
        return ""
    if control.recommendation:
        return control.recommendation
    # Only the signals this control is written about: a finding raises every
    # signal it matches (telnet on port 23 raises both insecure_protocol and
    # exposed_admin_service), but a control gets the text of the signal that
    # failed *it*, not of a bystander on the same evidence.
    fired = {signal for item in failing for signal in item.signals}
    fired &= set(control.all_signals)
    texts = [
        catalog.SIGNAL_RECOMMENDATIONS[name]
        for name in sig.SIGNALS
        if name in fired and name in catalog.SIGNAL_RECOMMENDATIONS
    ]
    if not texts:
        return ""
    shown, extra = texts[:3], len(texts) - 3
    if extra > 0:
        shown.append(f"И ещё {extra} наблюдение(я) — см. доказательства пункта.")
    return "\n\n".join(shown)


def _assess_control(control: catalog.Control, collected: dict[str, Any]) -> dict[str, Any]:
    if not set(control.requires) <= collected["available_sources"]:
        return {
            "control_id": control.control_id,
            "citation": control.citation,
            "title": control.title,
            "status": NOT_ASSESSED,
            "rationale": control.rationale,
            "signals": list(control.signals),
            "combinations": [list(group) for group in control.combinations],
            "severity_floor": control.severity_floor,
            "failing_count": 0,
            "accepted_count": 0,
            "evidence": [],
            # No recommendation here on purpose: a missing source is a reason,
            # and it already travels in not_assessed_reason. «Заведите активы»
            # would be a task, not a remediation.
            "recommendation": "",
            "not_assessed_reason": _missing_source_reason(
                set(control.requires) - collected["available_sources"]
            ),
        }

    failing: list[_Evidence] = []
    accepted = 0
    for item in collected["evidence"]:
        if not control.matched_by(item.signals):
            continue
        if not _meets_floor(item.severity, control.severity_floor):
            continue
        if item.accepted:
            accepted += 1
            continue
        failing.append(item)

    failing.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 0), reverse=True)
    return {
        "control_id": control.control_id,
        "citation": control.citation,
        "title": control.title,
        "status": FAILED if failing else PASSED,
        "rationale": control.rationale,
        "signals": list(control.signals),
        "combinations": [list(group) for group in control.combinations],
        "severity_floor": control.severity_floor,
        "failing_count": len(failing),
        "accepted_count": accepted,
        "evidence": [item.as_dict() for item in failing[:_EVIDENCE_SAMPLE]],
        "recommendation": _recommendation(control, failing),
        "not_assessed_reason": None,
    }


def assess(
    settings: Settings, *, framework_id: str, tenant_id: str | None = None
) -> dict[str, Any] | None:
    """Posture for one framework, or ``None`` if the framework is unknown."""

    framework = registry.resolve_framework(settings, framework_id, tenant_id)
    if framework is None:
        return None
    collected = _collect_evidence(settings, tenant_id)
    return _fold(framework, collected)


def assess_all(settings: Settings, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
    """Posture for every framework off one evidence pass (used by the report factory)."""

    collected = _collect_evidence(settings, tenant_id)
    return [_fold(framework, collected) for framework in registry.all_frameworks(settings, tenant_id)]


def snapshot(
    settings: Settings,
    *,
    framework_id: str,
    tenant_id: str,
) -> dict[str, Any] | None:
    """Point-in-time posture with every matching evidence item per control.

    Unlike the interactive posture summary, this is intentionally untruncated:
    it is the input to the signed evidence package an auditor archives. Evidence
    is collected once, so a package cannot mix controls read at different
    database moments merely because each control was queried separately.
    """

    framework = registry.resolve_framework(settings, framework_id, tenant_id)
    if framework is None:
        return None
    collected = _collect_evidence(settings, tenant_id)
    posture = _fold(framework, collected)
    controls = []
    for control in framework.controls:
        assessed = _assess_control(control, collected)
        items = [
            item
            for item in collected["evidence"]
            if control.matched_by(item.signals)
            and _meets_floor(item.severity, control.severity_floor)
        ]
        items.sort(
            key=lambda item: SEVERITY_ORDER.get(item.severity, 0),
            reverse=True,
        )
        assessed["evidence"] = [item.as_dict() for item in items]
        assessed["framework_id"] = framework.framework_id
        controls.append(assessed)
    posture["controls"] = controls
    posture["evidence_untruncated"] = True
    return posture


def _fold(framework: catalog.Framework, collected: dict[str, Any]) -> dict[str, Any]:
    controls = [_assess_control(control, collected) for control in framework.controls]
    assessed = [entry for entry in controls if entry["status"] != NOT_ASSESSED]
    passed = [entry for entry in assessed if entry["status"] == PASSED]
    return {
        "framework_id": framework.framework_id,
        "name": framework.name,
        "version": framework.version,
        "scope_note": framework.scope_note,
        "generated_at": collected["generated_at"].isoformat(),
        "asset_count": collected["asset_count"],
        "open_findings": collected["open_findings"],
        # Not subtracted from anything, and not a judgement: the number of
        # findings held out of this assessment by a false-positive verdict, so
        # the score can be read together with what it was built on.
        "suppressed_findings": collected["suppressed_findings"],
        "evidence_provenance": dict(collected.get("evidence_provenance") or {}),
        "controls_total": len(controls),
        "controls_assessed": len(assessed),
        "controls_passed": len(passed),
        "controls_failed": len(assessed) - len(passed),
        "controls_not_assessed": len(controls) - len(assessed),
        # Share of the *assessed* controls that pass. Deliberately not a
        # percentage of the framework: the catalogue is a subset of it, and a
        # number presented as "PCI DSS compliance" would be a false claim.
        "coverage_score": round(100.0 * len(passed) / len(assessed), 1) if assessed else None,
        "controls": controls,
    }


def control_evidence(
    settings: Settings,
    *,
    framework_id: str,
    control_id: str,
    tenant_id: str | None = None,
) -> dict[str, Any] | None:
    """Every piece of evidence behind one control, not just the sample."""

    framework = registry.resolve_framework(settings, framework_id, tenant_id)
    if framework is None:
        return None
    control = framework.control(control_id)
    if control is None:
        return None
    collected = _collect_evidence(settings, tenant_id)
    assessed = _assess_control(control, collected)
    items = [
        item
        for item in collected["evidence"]
        if control.matched_by(item.signals)
        and _meets_floor(item.severity, control.severity_floor)
    ]
    items.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 0), reverse=True)
    assessed["evidence"] = [item.as_dict() for item in items]
    assessed["framework_id"] = framework.framework_id
    return assessed
