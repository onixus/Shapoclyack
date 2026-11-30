"""Report factory (Sprint 4): branding, templates, schedules, render, delivery.

The interesting assertions are about the ways a report factory goes wrong:
branding that validates at render time instead of write time, a schedule that
retries a failed render every tick, a download path built from a stored string,
a "delivered" flag that hides a bounce, and a tenant able to read another
tenant's report.
"""

from __future__ import annotations

import base64
import json
import smtplib
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from api.services import vulnerabilities as vulns
from api.services.reports import branding as branding_service
from api.services.reports import delivery as report_delivery
from api.services.reports import content as content_builder
from api.services.reports import dispatcher as report_dispatcher
from api.services.reports import render as renderer
from api.services.reports import store
from tests.conftest import (
    auth_headers,
    configured_client,
    make_settings,
    requires_postgres,
)

pytestmark = requires_postgres

_HOSTS = [{"host": "8.8.8.8", "hostname": "app.example.com"}]
_FINDINGS = [
    {"host": "8.8.8.8", "port": "443", "cve": "CVE-2024-0001", "cvss": 9.8, "severity": "critical"},
    {"host": "8.8.8.8", "port": "80", "cve": "CVE-2024-0002", "cvss": 5.0, "severity": "medium"},
]

# The smallest valid PNG: an 1x1 image. Enough for the magic-number check the
# branding validator does, without a fixture file.
_PNG_1PX = base64.b64encode(
    bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
        "890000000a49444154789c6300010000050001"
        "0d0a2db40000000049454e44ae426082"
    )
).decode("ascii")


def _seed(tmp_path: Path):
    from api.services import assets as assets_service
    from api.services import tenants as tenants_service

    settings = make_settings(tmp_path)
    run_dir = settings.output_dir / "runs" / "run-1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "alive_hosts.json").write_text(json.dumps(_HOSTS), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(json.dumps(_FINDINGS), encoding="utf-8")

    tenants_service.load_tenants(settings)
    tenant_id = tenants_service.DEFAULT_TENANT_ID
    assets_service.upsert_assets_from_run(settings, tenant_id=tenant_id, run_id="run-1")
    vulns.register_findings_from_run(settings, tenant_id=tenant_id, run_id="run-1")
    return settings, tenant_id


# ------------------------------------------------------------------ branding


def test_branding_is_validated_on_write_not_at_render(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    admin = auth_headers(client, "admin")

    bad_colour = client.put("/api/reports/branding", headers=admin, json={"primary_color": "blue"})
    assert bad_colour.status_code == 400

    bad_logo = client.put(
        "/api/reports/branding",
        headers=admin,
        json={"logo_png": base64.b64encode(b"not a png").decode("ascii")},
    )
    assert bad_logo.status_code == 400

    ok = client.put(
        "/api/reports/branding",
        headers=admin,
        json={"org_name": "Acme MSSP", "primary_color": "#0b3d91", "logo_png": _PNG_1PX},
    )
    assert ok.status_code == 200
    assert ok.json()["org_name"] == "Acme MSSP"

    # Defaults are served for a tenant that never set anything, so a render
    # never has to cope with a missing row.
    assert branding_service.DEFAULT_ACCENT.startswith("#")


def test_branding_write_needs_admin(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    assert client.get("/api/reports/branding", headers=auth_headers(client, "viewer")).status_code == 200
    denied = client.put(
        "/api/reports/branding", headers=auth_headers(client, "operator"), json={"org_name": "X"}
    )
    assert denied.status_code == 403


# ----------------------------------------------------------------- templates


def test_template_crud_and_validation(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    operator = auth_headers(client, "operator")

    created = client.post(
        "/api/reports/templates",
        headers=operator,
        json={"name": "Monthly exec", "kind": "executive", "sections": {"trend": False}},
    )
    assert created.status_code == 201
    template_id = created.json()["template_id"]

    # A compliance template without a framework has nothing to assess.
    assert (
        client.post(
            "/api/reports/templates",
            headers=operator,
            json={"name": "Compliance", "kind": "compliance"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/reports/templates",
            headers=operator,
            json={"name": "Compliance", "kind": "compliance", "framework_id": "sox"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/reports/templates",
            headers=operator,
            json={"name": "Bad sections", "sections": {"astrology": True}},
        ).status_code
        == 400
    )
    # Names are unique per tenant: two "Monthly exec" templates in one console
    # list are indistinguishable to the person picking one.
    assert (
        client.post(
            "/api/reports/templates", headers=operator, json={"name": "Monthly exec"}
        ).status_code
        == 400
    )

    patched = client.patch(
        f"/api/reports/templates/{template_id}", headers=operator, json={"name": "Quarterly exec"}
    )
    assert patched.status_code == 200 and patched.json()["name"] == "Quarterly exec"
    assert client.delete(f"/api/reports/templates/{template_id}", headers=operator).status_code == 204
    assert client.get("/api/reports/templates", headers=operator).json() == []


# ----------------------------------------------------------------- rendering


@pytest.mark.parametrize("fmt", ["pdf", "html", "json"])
def test_generate_renders_every_format(tmp_path, monkeypatch, fmt):
    client = configured_client(tmp_path, monkeypatch)
    _seed(tmp_path)
    operator = auth_headers(client, "operator")

    response = client.post(
        "/api/reports/generate", headers=operator, json={"kind": "executive", "format": fmt}
    )
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["status"] == "ready" and report["size_bytes"] > 0

    download = client.get(
        f"/api/reports/{report['report_id']}/download", headers=auth_headers(client, "viewer")
    )
    assert download.status_code == 200
    if fmt == "pdf":
        assert download.content[:4] == b"%PDF"
    else:
        assert download.content


def test_the_json_export_is_the_same_report_as_the_pdf(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    operator = auth_headers(client, "operator")

    report = client.post(
        "/api/reports/generate", headers=operator, json={"kind": "executive", "format": "json"}
    ).json()
    key, _media, _name = store.resolve_report_object(
        settings, report["report_id"], tenant_id=tenant_id
    )
    body = json.loads(store.read_report_bytes(settings, key).decode("utf-8"))
    summary = client.get("/api/vulnerabilities/summary", headers=operator).json()
    assert body["kpis"]["open_total"] == summary["open_total"]
    assert body["kpis"]["breached"] == summary["breached"]


def test_compliance_report_carries_controls_and_executive_one_does_not(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    operator = auth_headers(client, "operator")

    compliance = client.post(
        "/api/reports/generate",
        headers=operator,
        json={"kind": "compliance", "framework_id": "pci-dss-4.0", "format": "json"},
    ).json()
    key, _media, _name = store.resolve_report_object(
        settings, compliance["report_id"], tenant_id=tenant_id
    )
    body = json.loads(store.read_report_bytes(settings, key).decode("utf-8"))
    assert body["compliance"][0]["framework_id"] == "pci-dss-4.0"
    assert body["compliance"][0]["controls"]

    executive = client.post(
        "/api/reports/generate", headers=operator, json={"kind": "executive", "format": "json"}
    ).json()
    key, _media, _name = store.resolve_report_object(
        settings, executive["report_id"], tenant_id=tenant_id
    )
    exec_body = json.loads(store.read_report_bytes(settings, key).decode("utf-8"))
    # Every framework's score, none of their control tables. The list is
    # frozen here rather than read off the catalogue so that a framework
    # silently dropping out of the executive report is a red test.
    assert {entry["framework_id"] for entry in exec_body["compliance"]} == {
        "pci-dss-4.0",
        "cis-controls-v8",
        "iso-27001-2022",
        "fstec-117",
        "fstec-21",
        "fstec-239",
        "fz-187",
        "gost-r-57580.1-2017",
    }
    assert all("controls" not in entry for entry in exec_body["compliance"])


def test_a_russian_compliance_report_carries_russian_statuses_and_recommendations(
    tmp_path, monkeypatch
):
    client = configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    operator = auth_headers(client, "operator")

    report = client.post(
        "/api/reports/generate",
        headers=operator,
        json={"kind": "compliance", "framework_id": "fstec-117", "format": "json"},
    ).json()
    key, _media, _name = store.resolve_report_object(
        settings, report["report_id"], tenant_id=tenant_id
    )
    body = json.loads(store.read_report_bytes(settings, key).decode("utf-8"))
    controls = {c["control_id"]: c for c in body["compliance"][0]["controls"]}
    # The seeded critical CVE fails КУ; the report carries the same status and
    # the same Russian recommendation the page shows.
    assert controls["КУ"]["status"] == "failed"
    assert controls["КУ"]["recommendation"].startswith("Закройте открытую находку")
    assert controls["КУ-сроки"]["status"] == "passed"
    assert controls["КУ-сроки"]["recommendation"] == ""
    assert all("recommendation" in c for c in controls.values())

    html = client.post(
        "/api/reports/generate",
        headers=operator,
        json={"kind": "compliance", "framework_id": "fstec-117", "format": "html"},
    ).json()
    key, _media, _name = store.resolve_report_object(
        settings, html["report_id"], tenant_id=tenant_id
    )
    page = store.read_report_bytes(settings, key).decode("utf-8")
    assert "Не соответствует" in page
    assert "Рекомендация" in page
    assert "Закройте открытую находку" in page
    assert "Доля оценённых пунктов, которые прошли" in page


def test_a_report_is_about_one_tenant_only(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    operator = auth_headers(client, "operator")
    report = client.post(
        "/api/reports/generate", headers=operator, json={"format": "json"}
    ).json()

    # Same id, a different tenant asking: not found, not "here you go".
    assert store.get_report(settings, report["report_id"], tenant_id="other") is None
    assert store.resolve_report_object(settings, report["report_id"], tenant_id="other") is None


def test_download_path_is_derived_not_read_from_the_row(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    report = client.post(
        "/api/reports/generate",
        headers=auth_headers(client, "operator"),
        json={"format": "json"},
    ).json()

    from sqlalchemy import select

    from api.db import models
    from api.db.engine import get_session

    with get_session(settings.postgres_url) as session:
        row = session.execute(
            select(models.GeneratedReport).where(
                models.GeneratedReport.report_id == report["report_id"]
            )
        ).scalar_one()
        row.storage_path = "../../../etc/passwd"
        session.commit()

    key, _media, name = store.resolve_report_object(
        settings, report["report_id"], tenant_id=tenant_id
    )
    assert name == f"{report['report_id']}.json"
    # The key is rebuilt from the row's tenant and id, so the poisoned
    # storage_path above reaches nothing: it is not consulted at all.
    assert key == f"reports/{tenant_id}/{report['report_id']}.json"


# ----------------------------------------------------------------- schedules


def test_schedule_validation_and_admin_only(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    operator = auth_headers(client, "operator")
    admin = auth_headers(client, "admin")
    template_id = client.post(
        "/api/reports/templates", headers=operator, json={"name": "Monthly exec"}
    ).json()["template_id"]

    denied = client.post(
        "/api/reports/schedules",
        headers=operator,
        json={"template_id": template_id, "name": "Monthly", "cron": "0 6 1 * *"},
    )
    assert denied.status_code == 403

    bad_cron = client.post(
        "/api/reports/schedules",
        headers=admin,
        json={"template_id": template_id, "name": "Monthly", "cron": "every monday"},
    )
    assert bad_cron.status_code == 400

    bad_recipient = client.post(
        "/api/reports/schedules",
        headers=admin,
        json={
            "template_id": template_id,
            "name": "Monthly",
            "cron": "0 6 1 * *",
            "recipients": [{"transport": "email", "target": "not-an-address"}],
        },
    )
    assert bad_recipient.status_code == 400

    created = client.post(
        "/api/reports/schedules",
        headers=admin,
        json={
            "template_id": template_id,
            "name": "Monthly",
            "cron": "0 6 1 * *",
            "recipients": [{"transport": "email", "target": "ciso@example.com"}],
        },
    )
    assert created.status_code == 201
    assert created.json()["next_run_at"]

    schedule_id = created.json()["schedule_id"]
    repointed = client.patch(
        f"/api/reports/schedules/{schedule_id}", headers=admin, json={"cron": "0 7 * * 1"}
    )
    # A cadence change re-anchors the next run rather than honouring the old one.
    assert repointed.status_code == 200
    assert repointed.json()["next_run_at"] != created.json()["next_run_at"]
    assert client.delete(f"/api/reports/schedules/{schedule_id}", headers=admin).status_code == 204


def test_a_schedule_cannot_point_at_another_tenants_template(tmp_path, monkeypatch):
    # Built for the tenant seeding and state reset, not for HTTP.
    configured_client(tmp_path, monkeypatch)
    settings, _tenant_id = _seed(tmp_path)
    with pytest.raises(store.ReportError):
        store.create_schedule(
            settings,
            tenant_id="default",
            template_id="rtpl_does_not_exist",
            name="Monthly",
            cron="0 6 1 * *",
        )


def test_dispatcher_renders_delivers_and_advances_the_schedule(tmp_path, monkeypatch):
    configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    template = store.create_template(settings, tenant_id=tenant_id, name="Monthly exec")
    schedule = store.create_schedule(
        settings,
        tenant_id=tenant_id,
        template_id=template["template_id"],
        name="Monthly",
        cron="0 6 1 * *",
        fmt="json",
        recipients=[{"transport": "email", "target": "ciso@example.com"}],
    )

    sent: list[dict] = []
    monkeypatch.setattr(
        report_delivery,
        "_send_email",
        lambda settings, recipient, **kwargs: sent.append(recipient)
        or {"transport": "email", "target": recipient["target"], "status": "delivered", "error": None},
    )

    dispatcher = report_dispatcher.ReportDispatcher(settings=settings)
    # Due by construction: the schedule's next run is a month out, so the tick
    # is given a clock past it rather than the test waiting for one.
    dispatcher.tick(now=datetime.now(UTC) + timedelta(days=40))

    assert sent == [{"transport": "email", "target": "ciso@example.com"}]
    reports = store.list_reports(settings, tenant_id=tenant_id)
    assert len(reports) == 1
    assert reports[0]["status"] == "ready"
    assert reports[0]["schedule_id"] == schedule["schedule_id"]
    assert reports[0]["delivery"][0]["status"] == "delivered"

    # And the occurrence is consumed: a second tick at the same clock must not
    # send the same report to the same customer again.
    dispatcher.tick(now=datetime.now(UTC) + timedelta(days=40))
    assert len(store.list_reports(settings, tenant_id=tenant_id)) == 1


def test_a_failed_render_is_recorded_and_does_not_retry_every_tick(tmp_path, monkeypatch):
    configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    template = store.create_template(settings, tenant_id=tenant_id, name="Monthly exec")
    store.create_schedule(
        settings,
        tenant_id=tenant_id,
        template_id=template["template_id"],
        name="Monthly",
        cron="0 6 1 * *",
        fmt="json",
    )

    from api.services.reports import content as content_builder

    def _boom(*args, **kwargs):
        raise RuntimeError("advisory dataset missing")

    monkeypatch.setattr(content_builder, "build", _boom)
    dispatcher = report_dispatcher.ReportDispatcher(settings=settings)
    when = datetime.now(UTC) + timedelta(days=40)
    dispatcher.tick(now=when)
    dispatcher.tick(now=when)

    reports = store.list_reports(settings, tenant_id=tenant_id)
    assert len(reports) == 1
    assert reports[0]["status"] == "failed"
    assert "advisory dataset missing" in reports[0]["error"]


def test_null_fields_in_a_patch_change_nothing(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    operator = auth_headers(client, "operator")
    admin = auth_headers(client, "admin")
    template_id = client.post(
        "/api/reports/templates",
        headers=operator,
        json={"name": "Monthly exec", "sections": {"trend": False}},
    ).json()["template_id"]
    schedule = client.post(
        "/api/reports/schedules",
        headers=admin,
        json={
            "template_id": template_id,
            "name": "Monthly",
            "cron": "0 6 1 * *",
            "recipients": [{"transport": "email", "target": "ciso@example.com"}],
        },
    ).json()

    # A null cron used to reach parse_cron(None) and 500; a null recipients list
    # used to leave the schedule delivering to nobody, silently.
    patched = client.patch(
        f"/api/reports/schedules/{schedule['schedule_id']}",
        headers=admin,
        json={"cron": None, "recipients": None, "format": None, "name": None},
    )
    assert patched.status_code == 200
    assert patched.json()["cron"] == "0 6 1 * *"
    assert patched.json()["recipients"] == schedule["recipients"]

    # Clearing is still possible, and says so.
    cleared = client.patch(
        f"/api/reports/schedules/{schedule['schedule_id']}",
        headers=admin,
        json={"recipients": []},
    )
    assert cleared.json()["recipients"] == []

    template = client.patch(
        f"/api/reports/templates/{template_id}",
        headers=operator,
        json={"sections": None, "kind": None},
    )
    assert template.status_code == 200
    assert template.json()["sections"] == {"trend": False}


def test_renaming_onto_an_existing_name_is_a_400_not_a_500(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    operator = auth_headers(client, "operator")
    first = client.post(
        "/api/reports/templates", headers=operator, json={"name": "Monthly exec"}
    ).json()
    client.post("/api/reports/templates", headers=operator, json={"name": "Quarterly exec"})

    clash = client.patch(
        f"/api/reports/templates/{first['template_id']}",
        headers=operator,
        json={"name": "Quarterly exec"},
    )
    assert clash.status_code == 400
    assert "already exists" in clash.json()["detail"]


def test_an_operator_cannot_delete_an_admins_schedule_through_its_template(
    tmp_path, monkeypatch
):
    client = configured_client(tmp_path, monkeypatch)
    operator = auth_headers(client, "operator")
    admin = auth_headers(client, "admin")
    template_id = client.post(
        "/api/reports/templates", headers=operator, json={"name": "Monthly exec"}
    ).json()["template_id"]
    schedule = client.post(
        "/api/reports/schedules",
        headers=admin,
        json={"template_id": template_id, "name": "Monthly", "cron": "0 6 1 * *"},
    ).json()

    # The row cascades (migration 0029), so an unguarded delete would take the
    # admin's customer delivery with it.
    refused = client.delete(f"/api/reports/templates/{template_id}", headers=operator)
    assert refused.status_code == 409
    assert "Monthly" in refused.json()["detail"]
    assert client.get("/api/reports/schedules", headers=operator).json()

    client.delete(f"/api/reports/schedules/{schedule['schedule_id']}", headers=admin)
    assert client.delete(f"/api/reports/templates/{template_id}", headers=operator).status_code == 204


def test_re_enabling_a_schedule_paused_past_its_fire_time_does_not_fire_at_once(
    tmp_path, monkeypatch
):
    configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    template = store.create_template(settings, tenant_id=tenant_id, name="Monthly exec")
    schedule = store.create_schedule(
        settings,
        tenant_id=tenant_id,
        template_id=template["template_id"],
        name="Monthly",
        cron="0 6 1 * *",
        fmt="json",
    )
    store.update_schedule(settings, schedule["schedule_id"], tenant_id=tenant_id, enabled=False)

    # Time passes over the stored occurrence while the schedule is off.
    from sqlalchemy import select

    from api.db import models
    from api.db.engine import get_session

    with get_session(settings.postgres_url) as session:
        row = session.execute(
            select(models.ReportSchedule).where(
                models.ReportSchedule.schedule_id == schedule["schedule_id"]
            )
        ).scalar_one()
        row.next_run_at = datetime(2020, 1, 1, tzinfo=UTC)
        session.commit()

    resumed = store.update_schedule(
        settings, schedule["schedule_id"], tenant_id=tenant_id, enabled=True
    )
    assert resumed["next_run_at"] > datetime.now(UTC).isoformat().replace("+00:00", "Z")
    assert store.due_schedules(settings, datetime.now(UTC)) == []


def test_a_relay_that_refuses_starttls_does_not_get_the_report(tmp_path, monkeypatch):
    settings = make_settings(
        tmp_path,
        report_smtp_host="relay.example.com",
        report_smtp_from="reports@example.com",
    )
    path = tmp_path / "report.json"
    path.write_text("{}", encoding="utf-8")

    class _Relay:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, *, context=None):
            raise smtplib.SMTPException("STARTTLS not supported")

        def send_message(self, message):  # pragma: no cover - must not be reached
            raise AssertionError("the report was sent over an unencrypted connection")

    monkeypatch.setattr(smtplib, "SMTP", lambda *args, **kwargs: _Relay())
    entries = report_delivery.deliver(
        settings,
        report={"report_id": "rpt_1", "title": "t", "format": "json", "generated_at": "now"},
        payload=path.read_bytes(),
        filename=path.name,
        recipients=[{"transport": "email", "target": "ciso@example.com"}],
    )
    assert entries[0]["status"] == "failed"
    assert "STARTTLS" in entries[0]["error"]


def test_starttls_gets_a_verifying_context(tmp_path, monkeypatch):
    """#309: ``starttls()`` with no context verifies neither chain nor hostname."""
    settings = make_settings(
        tmp_path,
        report_smtp_host="relay.example.com",
        report_smtp_from="reports@example.com",
    )
    path = tmp_path / "report.json"
    path.write_text("{}", encoding="utf-8")
    seen = {}

    class _Relay:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, *, context=None):
            seen["context"] = context

        def send_message(self, message):
            seen["sent"] = True

    monkeypatch.setattr(smtplib, "SMTP", lambda *args, **kwargs: _Relay())
    entries = report_delivery.deliver(
        settings,
        report={"report_id": "rpt_1", "title": "t", "format": "json", "generated_at": "now"},
        payload=path.read_bytes(),
        filename=path.name,
        recipients=[{"transport": "email", "target": "ciso@example.com"}],
    )

    assert entries[0]["status"] == "delivered"
    assert seen["sent"] is True
    context = seen["context"]
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_smtp_verification_can_be_turned_off_deliberately(tmp_path, monkeypatch):
    """An internal relay whose CA is not in the trust store still has an out."""
    settings = make_settings(
        tmp_path,
        report_smtp_host="relay.internal",
        report_smtp_from="reports@example.com",
        report_smtp_verify_tls=False,
    )
    path = tmp_path / "report.json"
    path.write_text("{}", encoding="utf-8")
    seen = {}

    class _Relay:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, *, context=None):
            seen["context"] = context

        def send_message(self, message):
            seen["sent"] = True

    monkeypatch.setattr(smtplib, "SMTP", lambda *args, **kwargs: _Relay())
    report_delivery.deliver(
        settings,
        report={"report_id": "rpt_1", "title": "t", "format": "json", "generated_at": "now"},
        payload=path.read_bytes(),
        filename=path.name,
        recipients=[{"transport": "email", "target": "ciso@example.com"}],
    )

    # check_hostname has to go down first, hence both assertions.
    assert seen["context"].check_hostname is False
    assert seen["context"].verify_mode == ssl.CERT_NONE


def test_delivery_records_one_entry_per_recipient(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    path = tmp_path / "report.json"
    path.write_text("{}", encoding="utf-8")
    report = {"report_id": "rpt_1", "title": "t", "format": "json", "generated_at": "now"}

    entries = report_delivery.deliver(
        settings,
        report=report,
        payload=path.read_bytes(),
        filename=path.name,
        recipients=[
            {"transport": "email", "target": "ciso@example.com"},
            {"transport": "carrier-pigeon", "target": "roof"},
        ],
    )
    assert [entry["status"] for entry in entries] == ["skipped", "failed"]
    # No SMTP relay configured is "skipped, and here is what to configure",
    # not a silent success.
    assert "OCTO_REPORT_SMTP_HOST" in entries[0]["error"]


def test_top_findings_use_the_lifecycles_own_definition_of_open(tmp_path, monkeypatch):
    configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    rows, _total = vulns.list_vulnerabilities(settings, tenant_id=tenant_id)
    # ACKNOWLEDGED is open, and a hand-written state list is how it stops being
    # counted in the table while the KPI block still counts it.
    vulns.transition(
        settings,
        tenant_id=tenant_id,
        vuln_id=rows[0]["vuln_id"],
        to_state="ACKNOWLEDGED",
        actor="operator",
    )

    body = content_builder.build(settings, tenant_id=tenant_id, kind="technical")
    assert len(body["top_findings"]) == body["kpis"]["open_total"]
    assert "ACKNOWLEDGED" in {item["state"] for item in body["top_findings"]}


def test_a_section_switched_on_is_rendered(tmp_path, monkeypatch):
    configured_client(tmp_path, monkeypatch)
    settings, tenant_id = _seed(tmp_path)
    # top_findings is not an executive default; asking for it must not be
    # accepted at write time and dropped at render time.
    body = content_builder.build(
        settings, tenant_id=tenant_id, kind="executive", sections={"top_findings": True}
    )
    assert "top_findings" in body["sections"]
    assert "top_findings" in body


def test_renderers_agree_on_a_zero_score_and_never_print_none(tmp_path):
    body = {
        "title": "t",
        "generated_at": "2026-08-31T10:00:00Z",
        "tenant_id": "default",
        "period_days": 90,
        "branding": {"org_name": "Acme"},
        "sections": ["top_findings", "assets"],
        "top_findings": [
            {
                "cve": "CVE-2024-0001",
                "asset_id": "a1",
                "severity": "low",
                # A real assessment of zero, not missing data.
                "contextual_score": 0.0,
                "state": "OPEN",
            }
        ],
        # An empty registry has no owner coverage to report.
        "assets": {"total": 0, "active": 0, "with_owner": 0, "without_owner": 0,
                   "with_business_service": 0, "owner_coverage_pct": None},
    }
    html_out = renderer.render_html(body)
    assert ">0.0<" in html_out
    assert "None%" not in html_out
    # The PDF is bytes; the assertion that matters is that it renders the same
    # body without raising, and the shared formatter is what keeps the two in
    # step.
    assert renderer.render_pdf(body)[:4] == b"%PDF"
    assert renderer._fmt_number(0.0) == "0.0"
    assert renderer._fmt_number(None) == "-"
    assert renderer._fmt_percent(None) == "n/a"


def test_retention_prunes_old_reports_and_their_files(tmp_path, monkeypatch):
    configured_client(tmp_path, monkeypatch, report_retention_days=30)
    settings = make_settings(tmp_path, report_retention_days=30)
    _seed(tmp_path)
    report = store.generate(settings, tenant_id="default", fmt="json")
    key, _media, _name = store.resolve_report_object(settings, report["report_id"])

    assert store.prune_reports(settings)["deleted"] == 0
    assert store.read_report_bytes(settings, key) is not None

    result = store.prune_reports(settings, now=datetime.now(UTC) + timedelta(days=31))
    assert result["deleted"] == 1
    assert store.read_report_bytes(settings, key) is None
    assert store.get_report(settings, report["report_id"]) is None


def _cyrillic_compliance_body() -> dict:
    """A compliance report body the Russian catalogues produce: Cyrillic on every line."""

    return {
        "title": "ООО «Пример» — Состояние соответствия (fstec-239)",
        "generated_at": "2026-09-16T10:00:00Z",
        "tenant_id": "default",
        "period_days": 90,
        "branding": {"org_name": "ООО «Пример»", "footer_text": "Конфиденциально"},
        "sections": ["compliance"],
        "compliance": [
            {
                "framework_id": "fstec-239",
                "name": "ФСТЭК № 239 (КИИ)",
                "version": "2017",
                "scope_note": "Меры групп АУД, ОПО, УКФ, ИАФ, УПД и ЗИС.",
                "coverage_score": 50.0,
                "controls_passed": 1,
                "controls_assessed": 2,
                "controls_failed": 1,
                "controls_not_assessed": 0,
                "controls": [
                    {
                        "control_id": "АУД.2",
                        "title": "Анализ уязвимостей и их устранение",
                        "status": "failed",
                        "failing_count": 1,
                        "accepted_count": 0,
                        "rationale": "Past the FSTEC window.",
                        "evidence": [],
                    },
                    {
                        "control_id": "ОПО.4",
                        "title": "Установка обновлений программного обеспечения",
                        "status": "passed",
                        "failing_count": 0,
                        "accepted_count": 0,
                        "rationale": "Inside the operator's own window.",
                        "evidence": [],
                    },
                ],
            }
        ],
    }


#: A Latin + Cyrillic subset of DejaVu Sans (27 KB, ``pyftsubset``), so the
#: Unicode path runs on every host — a test that skips on the macOS laptop and
#: in the slim CI container is a test of nothing.
_FONT_FIXTURES = Path(__file__).parent / "fixtures" / "fonts"


def _pdf_streams(out: bytes) -> list[bytes]:
    """Every stream object of a PDF, inflated where fpdf2 deflated it."""
    import re
    import zlib

    streams = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", out, re.DOTALL):
        raw = match.group(1)
        try:
            streams.append(zlib.decompress(raw))
        except zlib.error:
            streams.append(raw)
    return streams


def test_the_pdf_keeps_cyrillic_with_a_unicode_face(monkeypatch):
    """«АУД.2» has to reach the auditor as «АУД.2», not as «???.2».

    fpdf2's core fonts are Latin-1 only; with a TrueType face the text is
    passed through untouched and the face's ToUnicode map carries the
    Cyrillic code points the page uses. Asserted on that map rather than on
    the font's name: a regression that still embedded the face but routed
    text through ``_safe`` would keep the name and lose the letters.
    """
    monkeypatch.setattr(renderer, "_UNICODE_FONT_DIRS", (str(_FONT_FIXTURES),))
    pdf = renderer._BrandedPDF(_cyrillic_compliance_body())
    assert pdf.unicode_text
    assert pdf.txt("АУД.2") == "АУД.2"

    out = renderer.render_pdf(_cyrillic_compliance_body())
    assert out[:4] == b"%PDF"
    assert b"DejaVu" in out
    # U+0410 ('А'), U+0423 ('У'), U+0414 ('Д') from «АУД.2», as the ToUnicode
    # CMap spells them; the core-font PDF has no such map at all.
    cmaps = [s for s in _pdf_streams(out) if b"beginbfchar" in s or b"beginbfrange" in s]
    assert cmaps, "no ToUnicode map: the text did not go through the TrueType face"
    joined = b"".join(cmaps)
    assert all(code in joined for code in (b"0410", b"0423", b"0414"))


def test_the_pdf_degrades_to_core_fonts_without_a_unicode_face(monkeypatch):
    """A host with no TrueType face still gets its report on the first of the month."""
    monkeypatch.setattr(renderer, "_UNICODE_FONT_DIRS", ())
    out = renderer.render_pdf(_cyrillic_compliance_body())
    assert out[:4] == b"%PDF"
    assert b"DejaVu" not in out


def test_a_font_the_host_cannot_serve_does_not_fail_the_report(tmp_path, monkeypatch):
    """``is_file()`` cannot tell a good face from a truncated one; only parsing can.

    A zero-byte DejaVuSans.ttf on a bind-mounted font directory used to raise
    out of the constructor, and ``store.generate`` would then record every
    tenant's PDF report as failed until somebody fixed the file.
    """
    (tmp_path / "DejaVuSans.ttf").write_bytes(b"")
    monkeypatch.setattr(renderer, "_UNICODE_FONT_DIRS", (str(tmp_path),))
    out = renderer.render_pdf(_cyrillic_compliance_body())
    assert out[:4] == b"%PDF"
    assert b"DejaVu" not in out
