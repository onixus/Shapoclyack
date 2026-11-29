"""Data-only import validation does not need a database."""
from __future__ import annotations

import copy
import csv
import io
import json

import pytest

from api.services.compliance import definitions as d


def example():
    return {
        "framework_id": "custom-acme-v1", "name": "ACME", "version": "1",
        "scope_note": "Technical observations only.",
        "controls": [{"control_id": "АНЗ.1", "title": "Known vulnerabilities",
                      "signals": ["unpatched_cve"], "rationale": "Open CVEs on the estate."}],
    }


def csv_document(document):
    out = io.StringIO(newline="")
    metadata = ("framework_id", "name", "version", "scope_note")
    fields = [
        *metadata, "control_id", "title", "signals", "combinations", "requires",
        "severity_floor", "rationale", "recommendation",
    ]
    writer = csv.DictWriter(out, fields)
    writer.writeheader()
    for control in document["controls"]:
        row = {key: document[key] for key in metadata} | control
        for key in ("signals", "combinations", "requires"):
            if key in row:
                row[key] = json.dumps(row[key])
        writer.writerow(row)
    return out.getvalue()


def test_json_csv_bom_and_digest_roundtrip():
    raw = example()
    normalized = d.normalize(raw)
    assert d.parse("\ufeff" + json.dumps(raw), "json") == normalized
    assert d.parse("\ufeff" + csv_document(raw), "csv") == normalized
    assert d.normalize(normalized) == normalized
    assert d.digest(d.parse(json.dumps(raw, indent=3), "json")) == d.digest(normalized)
    assert normalized["controls"][0]["requires"] == ["findings"]
    assert "requires" not in raw["controls"][0]


def test_recommendation_is_optional_and_bounded():
    # An import without the field is valid, exactly as before: the per-signal
    # map supplies the text at assessment time.
    raw = example()
    normalized = d.normalize(raw)
    assert normalized["controls"][0]["recommendation"] == ""
    # An explicit empty string is the same "no override".
    raw["controls"][0]["recommendation"] = ""
    assert d.normalize(raw)["controls"][0]["recommendation"] == ""
    # A non-empty override survives normalisation and the CSV roundtrip.
    raw["controls"][0]["recommendation"] = "Закройте открытую находку с CVE."
    assert d.normalize(raw)["controls"][0]["recommendation"] == "Закройте открытую находку с CVE."
    assert d.parse(csv_document(raw), "csv") == d.normalize(raw)
    # Bounded at 2000 characters; any other unknown field is still rejected.
    raw["controls"][0]["recommendation"] = "x" * 2001
    with pytest.raises(d.DefinitionError):
        d.normalize(raw)
    raw = example()
    raw["controls"][0]["surprise"] = "nope"
    with pytest.raises(d.DefinitionError):
        d.normalize(raw)


@pytest.mark.parametrize("patch", [
    {"signals": []}, {"signals": "unpatched_cve"}, {"signals": ["compliant"]},
    {"signals": ["unpatched_cve", "unpatched_cve"]}, {"signals": [1]},
    {"requires": []}, {"requires": ["assets"]}, {"requires": "findings"},
    {"severity_floor": "critical OR true"}, {"severity_floor": None},
    {"signals": ["stale_asset"], "severity_floor": "high"},
    {"signals": ["unassessable_software"], "severity_floor": "critical"},
    {"combinations": [["unpatched_cve"]]},
    {"combinations": [["unpatched_cve", "stale_asset"]]},
    {"combinations": [["unpatched_cve", "known_exploited"], ["known_exploited", "unpatched_cve"]]},
    {"control_id": "../escape"}, {"control_id": ""}, {"title": "\u0000"},
    {"title": "\ud800"}, {"rationale": ""}, {"expression": "1 == 1"},
])
def test_invalid_control_is_rejected_atomically(patch):
    raw = example()
    raw["controls"].append(dict(raw["controls"][0], control_id="second") | patch)
    with pytest.raises(d.DefinitionError):
        d.normalize(raw)


@pytest.mark.parametrize("patch", [
    {"framework_id": "pci-dss-4.0"}, {"framework_id": "custom-../escape"},
    {"framework_id": "custom-" + "a" * 58},
    {"schema_version": True}, {"schema_version": 2}, {"controls": []},
    {"controls": {}}, {"tenant_id": "another-tenant"}, {"name": None},
])
def test_invalid_framework(patch):
    with pytest.raises(d.DefinitionError):
        d.normalize(example() | patch)


def test_duplicate_controls_and_limits():
    raw = example()
    raw["controls"] *= 2
    with pytest.raises(d.DefinitionError, match="duplicate control_id"):
        d.normalize(raw)
    with pytest.raises(d.DefinitionError, match="controls"):
        d.normalize(example() | {"controls": example()["controls"] * (d.MAX_CONTROLS + 1)})
    with pytest.raises(d.DefinitionError, match="exceeds"):
        d.parse("я" * (d.MAX_BYTES // 2 + 1), "json")


@pytest.mark.parametrize("text", ['{"x":1,"x":2}', '{"x":NaN}', '[' * 2000, '{} trailing'])
def test_malformed_json(text):
    with pytest.raises(d.DefinitionError):
        d.parse(text, "json")


def test_csv_inconsistent_metadata_or_row_shape():
    raw = example()
    raw["controls"].append(dict(raw["controls"][0], control_id="second"))
    content = csv_document(raw)
    # Alter only the second row's framework name.
    lines = content.splitlines()
    lines[-1] = lines[-1].replace("ACME", "OTHER")
    with pytest.raises(d.DefinitionError, match="same framework"):
        d.parse("\n".join(lines), "csv")
    with pytest.raises(d.DefinitionError):
        d.parse(content + "missing,columns\n", "csv")
    with pytest.raises(d.DefinitionError):
        d.parse(content.replace("framework_id,name", "name,name", 1), "csv")


def test_source_requirements_cannot_be_weakened():
    raw = example()
    raw["controls"][0]["signals"] = ["stale_asset", "unpatched_cve"]
    assert d.normalize(raw)["controls"][0]["requires"] == ["assets", "findings"]
    raw["controls"][0]["requires"] = ["findings"]
    with pytest.raises(d.DefinitionError, match="cannot omit"):
        d.normalize(raw)


def test_valid_conjunction_and_strengthened_requirements():
    raw = example()
    control = raw["controls"][0]
    control["signals"] = []
    control["combinations"] = [["unpatched_cve", "internet_exposed_finding"]]
    control["requires"] = ["assets", "findings"]
    assert d.normalize(raw)["controls"][0]["requires"] == ["assets", "findings"]


def test_canonicalization_does_not_mutate_caller():
    raw = example()
    original = copy.deepcopy(raw)
    d.normalize(raw)
    assert raw == original


@pytest.mark.parametrize("content", ['{"\\ud800":1}', '{"\\ud800":1,"\\ud800":2}'])
def test_error_messages_are_safe_utf8_for_http(content):
    with pytest.raises(d.DefinitionError) as caught:
        d.parse(content, "json")
    assert str(caught.value).encode("utf-8")


def test_custom_definition_columns_follow_data_subject_contract():
    from api.services import data_subject

    assert data_subject.SUBJECT_COLUMNS[
        ("compliance_framework_definitions", "created_by")
    ][0] == data_subject.PSEUDONYM
    assert data_subject.SUBJECT_COLUMNS[
        ("compliance_framework_definitions", "definition")
    ][0] == data_subject.RETAINED


def test_report_validation_resolves_framework_in_tenant_scope(monkeypatch):
    from api.services.reports import store as report_store

    seen = {}

    def resolve(settings, framework_id, tenant_id):
        seen.update(settings=settings, framework_id=framework_id, tenant_id=tenant_id)
        return object()

    monkeypatch.setattr(report_store.compliance_registry, "resolve_framework", resolve)
    settings = object()
    report_store._validate_template(
        settings, "tenant-a", "compliance", "custom-acme-v1", {}
    )
    assert seen == {
        "settings": settings,
        "framework_id": "custom-acme-v1",
        "tenant_id": "tenant-a",
    }


def test_recommendation_is_built_only_from_the_controls_own_failing_signals():
    # No database: _recommendation is a pure function of the control and the
    # failing evidence.
    from api.services.compliance import frameworks as catalog
    from api.services.compliance import service
    from api.services.compliance import signals as sig

    class _Item:
        def __init__(self, signals):
            self.signals = signals

    protocol_only = catalog.Control(
        control_id="ЗКС.1-протокол",
        title="Открытые протоколы",
        signals=(sig.INSECURE_PROTOCOL,),
    )
    # A custom override never leaves the control at passed: empty failing
    # evidence means an empty recommendation.
    custom = catalog.Control(
        control_id="X.1",
        title="Custom",
        signals=(sig.UNPATCHED_CVE,),
        recommendation="свой текст",
    )
    assert service._recommendation(custom, []) == ""
    # At failed the override wins over the map.
    assert service._recommendation(custom, [_Item({sig.UNPATCHED_CVE})]) == "свой текст"
    # A bystander signal on the same evidence (telnet raises both
    # insecure_protocol and exposed_admin_service) is not this control's text.
    assert service._recommendation(
        protocol_only, [_Item({sig.INSECURE_PROTOCOL, sig.EXPOSED_ADMIN_SERVICE})]
    ) == catalog.SIGNAL_RECOMMENDATIONS[sig.INSECURE_PROTOCOL]
