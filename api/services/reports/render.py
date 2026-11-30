"""Rendering a report body to PDF, HTML, JSON, CSV or XLSX (Sprint 4, #355).

The renderers over the one body ``content.build`` produced. None of them
queries anything: a renderer that reached back into the database could produce
a PDF whose numbers disagree with the JSON export taken a second earlier, and
"the report says 41, the API says 40" is the kind of discrepancy that costs an
MSSP a customer call rather than a bug report.

The PDF uses a Unicode TrueType face when the host has one (DejaVu Sans, which
the images install — see ``_UNICODE_FONT_DIRS``) and ``fpdf2``'s core fonts
otherwise. ``scanner/pipeline/pdf_report`` uses the same lookup for the scan
``summary.pdf``. The core fonts are Latin-1
only, and the Russian compliance catalogues put Cyrillic measure codes on every
page of a compliance report — «АУД.2» rendered as «???.2» is a report an
auditor cannot use — which is why the face is looked for. Without it every
string still goes through ``_safe``: a customer name with a character the core
fonts lack must degrade to a replacement character, not raise mid-render on
the first of the month.

The HTML renderer emits a self-contained document with no external references —
no CDN, no webfont, no tracking pixel. It is emailed to people outside the
installation, and a report that phones home when opened is a report a security
team will not forward.
"""

from __future__ import annotations

import base64
import html
import io
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from fpdf import FPDF

from api.services.reports import branding as branding_service
from api.services.reports import spreadsheet

logger = logging.getLogger(__name__)

FORMATS = ("pdf", "html", "json", "csv", "xlsx")

MEDIA_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

_SEVERITIES = ("critical", "high", "medium", "low", "unknown")
_SLA_LABELS = {
    "on_track": "On track",
    "due_soon": "Due soon",
    "breached": "Breached",
    "accepted": "Accepted risk",
    "none": "No deadline",
}
_STATUS_LABELS = {"passed": "Pass", "failed": "Fail", "not_assessed": "No source data"}
# Printed under the count so a leadership summary cannot read the number as a
# regulator verdict. An empty source is excluded from the score, not passed.
_NO_SOURCE_NOTE = (
    "No source data is not a regulator verdict and is not a pass. "
    "A control stays in this count until the tenant has the findings, asset "
    "registry or endpoint inventory that control is wired to."
)
# Same meaning, Russian wording, for the Russian catalogues: «не оценено» is
# not «соответствует» and not a regulator verdict.
_RU_NO_SOURCE_NOTE = (
    "«Не оценено» — это не вердикт регулятора и не «соответствует». Пункт "
    "остаётся в этом счёте, пока у организации нет находок, реестра активов "
    "или инвентаря конечных точек, к которым привязан пункт."
)


def _is_ru_framework(framework: dict[str, Any]) -> bool:
    from api.services.compliance import frameworks as catalog

    return str(framework.get("framework_id") or "") in catalog.RU_FRAMEWORK_IDS


def _status_label(framework: dict[str, Any], status: Any) -> str:
    labels = spreadsheet.RU_STATUS_LABELS if _is_ru_framework(framework) else _STATUS_LABELS
    return labels.get(str(status), str(status))


def _control_headers(framework: dict[str, Any]) -> list[str]:
    if _is_ru_framework(framework):
        return ["Пункт", "Название", "Статус", "Несоответствий", "Рекомендация"]
    return ["Normative ref", "Title", "Status", "Failing", "Recommendation"]


def _score_label(framework: dict[str, Any]) -> str:
    # The caption names what the number is: the share of *assessed* controls
    # that pass — never «соответствие» with the document.
    if _is_ru_framework(framework):
        return "Доля оценённых пунктов, которые прошли"
    return "Assessed controls passing"


def _safe(text: object) -> str:
    return str(text if text is not None else "").encode("latin-1", errors="replace").decode(
        "latin-1"
    )


#: Where a Unicode TrueType face is looked for, in order. The API and
#: all-in-one images install Debian's ``fonts-dejavu-core``; the other entries
#: are where the same package lands on Fedora, Arch and a hand-installed font.
#: An installation with none of them keeps the core fonts and ``_safe``'s
#: replacement character, which is the behaviour before this lookup existed,
#: not a failure — a report must render on the first of the month whatever the
#: host has. Module-level so a test can point it somewhere or empty it.
_UNICODE_FONT_DIRS: tuple[str, ...] = (
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/dejavu-sans-fonts",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/TTF",
    "/usr/local/share/fonts",
)
_UNICODE_FONT_FAMILY = "DejaVu"
_UNICODE_FONT_FILES = {
    "": "DejaVuSans.ttf",
    "B": "DejaVuSans-Bold.ttf",
    "I": "DejaVuSans-Oblique.ttf",
}


def find_unicode_font() -> dict[str, Path] | None:
    """The DejaVu Sans faces to register, by fpdf style, or ``None``.

    Bold and oblique fall back to the regular file when only it is present
    (``fonts-dejavu-core`` ships no oblique): a heading set in regular weight
    is a cosmetic loss, a heading set in a font that raises is not a report.
    """

    for directory in _UNICODE_FONT_DIRS:
        regular = Path(directory) / _UNICODE_FONT_FILES[""]
        if not regular.is_file():
            continue
        faces = {"": regular}
        for style in ("B", "I"):
            candidate = Path(directory) / _UNICODE_FONT_FILES[style]
            faces[style] = candidate if candidate.is_file() else regular
        return faces
    return None


def _hex_to_rgb(value: str | None, fallback: tuple[int, int, int]) -> tuple[int, int, int]:
    raw = (value or "").lstrip("#")
    if len(raw) == 3:
        raw = "".join(char * 2 for char in raw)
    if len(raw) != 6:
        return fallback
    try:
        return (int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16))
    except ValueError:
        return fallback


def _asset_label(item: dict[str, Any]) -> str:
    """The scanned domain and its address, not the opaque asset id.

    A domain scan's finding is about a name that resolved to an address.
    Printing only one of them, or only the asset id, makes the reader look the
    other up. The id is the last resort, for an asset with neither.
    """
    name = str(item.get("primary_fqdn") or "").strip()
    address = str(item.get("primary_ip") or "").strip()
    if name and address and name != address:
        return f"{name} ({address})"
    return name or address or str(item.get("asset_id") or "")


def _fmt_number(value: object) -> str:
    """A number, or ``-`` when there is none.

    ``value or "-"`` is the trap this exists to avoid: a contextual score of
    0.0 is a real assessment, and rendering it as "no data" in the HTML while
    the PDF prints 0.0 makes two renderings of one report disagree."""

    return "-" if value is None else str(value)


def _finding_details(item: dict[str, Any]) -> list[tuple[str, str]]:
    """Shared bounded presentation for actionable non-CVE report entries."""
    if item.get("cve") or not item.get("finding_type"):
        return []
    details = [(label, str(item[key])) for key, label in (
        ("finding_type", "Finding type"), ("detector_source", "Detector"),
        ("template_id", "Template"), ("remediation", "Remediation"),
    ) if item.get(key)]
    evidence = item.get("finding_evidence")
    if isinstance(evidence, dict):
        details.append(("Evidence observations", str(evidence.get("observation_count", 0))))
    return details


def _fmt_percent(value: object) -> str:
    return "n/a" if value is None else f"{value}%"


def _fmt_date(value: str | None) -> str:
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(value)


# --------------------------------------------------------------------------- PDF


class _BrandedPDF(FPDF):
    def __init__(self, body: dict[str, Any]) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        brand = body.get("branding") or {}
        self.org_name = str(brand.get("org_name") or "")
        self.footer_text = str(brand.get("footer_text") or "Confidential")
        self.primary = _hex_to_rgb(brand.get("primary_color"), (30, 58, 138))
        self.accent = _hex_to_rgb(brand.get("accent_color"), (59, 130, 246))
        self._logo = _decode_logo(brand.get("logo_png"))
        # Same contract as the logo below: a font the host has but cannot
        # actually serve (zero bytes, truncated, unreadable by the API's user)
        # must not fail the report. ``is_file()`` in the lookup cannot tell
        # those apart from a good one; only parsing can.
        faces = find_unicode_font()
        self.font_family = "Helvetica"
        self.unicode_text = False
        if faces is None:
            # Said once per render, not once per string: the report still
            # goes out, but an operator reading «???.2» on it needs somewhere
            # to find out why.
            logger.warning(
                "no Unicode TrueType face found in %s; PDF text outside Latin-1 "
                "is rendered as replacement characters",
                ", ".join(_UNICODE_FONT_DIRS),
            )
        else:
            try:
                for style, path in faces.items():
                    self.add_font(_UNICODE_FONT_FAMILY, style=style, fname=str(path))
            except Exception as exc:  # noqa: BLE001 - a bad font must not fail the report
                logger.warning(
                    "Unicode TrueType face at %s could not be loaded (%s); PDF text "
                    "outside Latin-1 is rendered as replacement characters",
                    faces[""].parent,
                    exc,
                )
            else:
                self.font_family = _UNICODE_FONT_FAMILY
                self.unicode_text = True
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(left=15, top=16, right=15)

    def txt(self, value: object) -> str:
        """A string the current face can set: as-is with a Unicode face, Latin-1 otherwise."""

        if self.unicode_text:
            return str(value if value is not None else "")
        return _safe(value)

    def header(self) -> None:
        self.set_x(self.l_margin)
        if self._logo is not None:
            try:
                self.image(io.BytesIO(self._logo), x=self.l_margin, y=8, h=8)
                self.set_x(self.l_margin + 30)
            except Exception:  # noqa: BLE001 - a bad logo must not fail the report
                self._logo = None
                self.set_x(self.l_margin)
        self.set_font(self.font_family, "B", 9)
        self.set_text_color(*self.primary)
        self.cell(0, 6, self.txt(self.org_name or "Security report"), align="L")
        self.ln(7)
        y = self.get_y()
        self.set_draw_color(*self.accent)
        self.set_line_width(0.4)
        self.line(self.l_margin, y, self.w - self.r_margin, y)
        self.ln(4)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_x(self.l_margin)
        self.set_font(self.font_family, "", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, self.txt(f"{self.footer_text}  |  Page {self.page_no()}"), align="C")


def _decode_logo(value: str | None) -> bytes | None:
    if not value:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except Exception:  # noqa: BLE001 - validated on write; never fail a render here
        return None


def _width(pdf: FPDF) -> float:
    return pdf.w - pdf.l_margin - pdf.r_margin


def _title(pdf: _BrandedPDF, text: str) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.ln(3)
    pdf.set_font(pdf.font_family, "B", 13)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, pdf.txt(text), new_x="LMARGIN", new_y="NEXT")
    y = pdf.get_y()
    pdf.set_draw_color(226, 232, 240)
    pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)


def _kv(pdf: _BrandedPDF, key: str, value: object) -> None:
    pdf.set_x(pdf.l_margin)
    key_w = 62.0
    y = pdf.get_y()
    pdf.set_font(pdf.font_family, "B", 10)
    pdf.set_text_color(51, 65, 85)
    pdf.cell(key_w, 6, pdf.txt(key))
    pdf.set_xy(pdf.l_margin + key_w, y)
    pdf.set_font(pdf.font_family, "", 10)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(_width(pdf) - key_w, 6, pdf.txt(value))
    pdf.set_x(pdf.l_margin)


def _fit(pdf: FPDF, text: str, width: float) -> str:
    """``text`` cut to what the current face sets inside ``width`` millimetres."""

    measured = pdf.get_string_width(text)
    if measured <= width:
        return text
    # One proportional cut, then trim the few glyphs the proportion missed.
    text = text[: max(1, int(len(text) * width / measured))]
    while len(text) > 1 and pdf.get_string_width(text) > width:
        text = text[:-1]
    return text


def _table(pdf: _BrandedPDF, headers: list[str], rows: list[list[str]], widths: list[float]) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.set_font(pdf.font_family, "B", 9)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_text_color(15, 23, 42)
    for header, width in zip(headers, widths, strict=True):
        pdf.cell(width, 7, pdf.txt(header), border=1, fill=True)
    pdf.ln()
    pdf.set_font(pdf.font_family, "", 9)
    for row in rows:
        pdf.set_x(pdf.l_margin)
        for cell, width in zip(row, widths, strict=True):
            # Truncated rather than wrapped: a wrapped cell in fpdf's simple
            # cell layout desynchronises the row height from its neighbours.
            # Measured, not counted: a character budget tuned for Helvetica
            # let a Cyrillic title in DejaVu run into the next column.
            pdf.cell(width, 6, _fit(pdf, pdf.txt(cell), width - 2), border=1)
        pdf.ln()
    pdf.set_x(pdf.l_margin)


def render_pdf(body: dict[str, Any]) -> bytes:
    pdf = _BrandedPDF(body)
    pdf.add_page()
    width = _width(pdf)

    pdf.set_x(pdf.l_margin)
    pdf.set_font(pdf.font_family, "B", 18)
    pdf.set_text_color(*pdf.primary)
    pdf.multi_cell(width, 9, pdf.txt(body.get("title") or "Security report"))
    pdf.set_x(pdf.l_margin)
    pdf.set_font(pdf.font_family, "", 10)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(
        width,
        6,
        pdf.txt(
            "Vulnerability posture for the period ending "
            f"{_fmt_date(body.get('generated_at'))}."
        ),
    )
    pdf.ln(2)
    _kv(pdf, "Organisation", body.get("branding", {}).get("org_name") or body.get("tenant_id"))
    _kv(pdf, "Generated", _fmt_date(body.get("generated_at")))
    _kv(pdf, "Trend window", f"{body.get('period_days', 90)} days")

    sections = body.get("sections") or []
    if "kpis" in sections:
        kpis = body.get("kpis") or {}
        _title(pdf, "Executive summary")
        _kv(pdf, "Open findings", kpis.get("open_total", 0))
        if "cve_findings" in kpis and "non_cve_findings" in kpis:
            _kv(pdf, "CVE findings (all states)", kpis["cve_findings"])
            _kv(pdf, "Non-CVE findings (all states)", kpis["non_cve_findings"])
        _kv(pdf, "Estate risk (worst open)", kpis.get("estate_risk") or "none")
        _kv(pdf, "Past SLA deadline", kpis.get("breached", 0))
        _kv(pdf, "Untriaged", kpis.get("untriaged", 0))
        _kv(pdf, "Unassigned", kpis.get("unassigned", 0))
        _kv(pdf, "Closed to date", kpis.get("closed_total", 0))
        _kv(
            pdf,
            "Closures confirmed by re-scan",
            f"{kpis.get('machine_verified_closed', 0)} "
            f"({kpis.get('machine_verification_rate', 0.0)}%)",
        )

    if "severity" in sections:
        severity = body.get("severity") or {}
        _title(pdf, "Open findings by severity")
        _table(
            pdf,
            ["Severity", "Open"],
            [[name.capitalize(), str(int(severity.get(name, 0)))] for name in _SEVERITIES],
            [width / 2, width / 2],
        )

    if "sla" in sections:
        sla = body.get("sla") or {}
        _title(pdf, "Remediation against SLA")
        _table(
            pdf,
            ["SLA state", "Findings"],
            [[label, str(int(sla.get(key, 0)))] for key, label in _SLA_LABELS.items()],
            [width / 2, width / 2],
        )

    if "trend" in sections:
        trend = body.get("trend") or []
        _title(pdf, "Risk trend")
        if trend:
            step = max(1, len(trend) // 12)
            _table(
                pdf,
                ["Date", "Open", "Breached", "Estate risk"],
                [
                    [
                        _fmt_date(point.get("recorded_at"))[:10],
                        str(point.get("open_total", 0)),
                        str(point.get("breached", 0)),
                        str(point.get("estate_risk") or "-"),
                    ]
                    for point in trend[::step]
                ],
                [width * 0.3, width * 0.2, width * 0.2, width * 0.3],
            )
        else:
            _kv(pdf, "Snapshots", "none recorded in this window")

    if "top_findings" in sections:
        findings = body.get("top_findings") or []
        _title(pdf, "Highest-risk open findings")
        if findings:
            _table(
                pdf,
                ["Finding", "Asset", "Severity", "Score", "State"],
                [
                    [
                        str(item.get("cve") or item.get("title") or ""),
                        _asset_label(item),
                        str(item.get("severity") or ""),
                        _fmt_number(item.get("contextual_score")),
                        str(item.get("state") or ""),
                    ]
                    for item in findings
                ],
                [width * 0.34, width * 0.24, width * 0.14, width * 0.12, width * 0.16],
            )
            for item in findings:
                details = _finding_details(item)
                if details:
                    _title(pdf, str(item.get("title") or item.get("template_id") or "Finding"))
                    for label, value in details:
                        _kv(pdf, label, value)
        else:
            _kv(pdf, "Open findings", "none")

    if "assets" in sections:
        assets = body.get("assets") or {}
        _title(pdf, "Asset coverage")
        _kv(pdf, "Assets", assets.get("total", 0))
        _kv(pdf, "Active", assets.get("active", 0))
        _kv(
            pdf,
            "With an owner",
            f"{assets.get('with_owner', 0)} ({_fmt_percent(assets.get('owner_coverage_pct'))})",
        )
        _kv(pdf, "Without an owner", assets.get("without_owner", 0))
        _kv(pdf, "With a business service", assets.get("with_business_service", 0))

    if "risk_acceptance" in sections:
        register = body.get("risk_acceptance") or {}
        entries = register.get("entries") or []
        _title(pdf, "Accepted risk register")
        _kv(pdf, "Acceptances in force", register.get("active", 0))
        _kv(pdf, "Lapsed in this period", register.get("expired", 0))
        if register.get("self_approved"):
            # Named on the page, not only in the data: an acceptance the
            # requester signed themselves is the finding this report exists to
            # surface, and a reader who has to count columns will not.
            _kv(pdf, "Approved by the requester", register.get("self_approved", 0))
        if entries:
            _table(
                pdf,
                ["Finding", "Owner", "Approved by", "Until", "Status"],
                [
                    [
                        str(entry.get("cve") or entry.get("title") or entry.get("vuln_id") or ""),
                        str(entry.get("asset_owner") or entry.get("assignee") or ""),
                        str(entry.get("approved_by") or ""),
                        _fmt_date(entry.get("until")),
                        str(entry.get("status") or ""),
                    ]
                    for entry in entries
                ],
                [width * 0.28, width * 0.22, width * 0.20, width * 0.20, width * 0.10],
            )
            if register.get("truncated"):
                _kv(pdf, "Not shown", f"{register.get('truncated')} more")
        else:
            _kv(pdf, "Accepted risk", "none")

    if "compliance" in sections:
        for framework in body.get("compliance") or []:
            ru = _is_ru_framework(framework)
            _title(pdf, f"{framework.get('name')} {framework.get('version')}")
            score = framework.get("coverage_score")
            _kv(
                pdf,
                _score_label(framework),
                f"{framework.get('controls_passed', 0)}/{framework.get('controls_assessed', 0)}"
                + (f" ({score}%)" if score is not None else ""),
            )
            _kv(
                pdf,
                "Не оценено" if ru else "No source data",
                framework.get("controls_not_assessed", 0),
            )
            pdf.set_font(pdf.font_family, "I", 8)
            pdf.set_text_color(100, 116, 139)
            pdf.multi_cell(width, 4.5, pdf.txt(_RU_NO_SOURCE_NOTE if ru else _NO_SOURCE_NOTE))
            pdf.ln(1)
            pdf.set_font(pdf.font_family, "I", 8)
            pdf.set_text_color(100, 116, 139)
            pdf.multi_cell(width, 4.5, pdf.txt(framework.get("scope_note") or ""))
            pdf.ln(1)
            controls = framework.get("controls") or []
            if controls:
                _table(
                    pdf,
                    _control_headers(framework),
                    [
                        [
                            spreadsheet.control_ref(control),
                            str(control.get("title")),
                            _status_label(framework, control.get("status")),
                            str(control.get("failing_count", 0)),
                            str(control.get("recommendation") or ""),
                        ]
                        for control in controls
                    ],
                    [width * 0.12, width * 0.40, width * 0.14, width * 0.08, width * 0.26],
                )

    return bytes(pdf.output())


# -------------------------------------------------------------------------- HTML


def _rows(pairs: list[tuple[str, Any]]) -> str:
    return "".join(
        f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
        for key, value in pairs
    )


def render_html(body: dict[str, Any]) -> str:
    brand = body.get("branding") or {}
    primary = html.escape(str(brand.get("primary_color") or branding_service.DEFAULT_PRIMARY))
    accent = html.escape(str(brand.get("accent_color") or branding_service.DEFAULT_ACCENT))
    sections = body.get("sections") or []
    parts: list[str] = []

    logo = brand.get("logo_png")
    header_logo = (
        f'<img class="logo" alt="" src="data:image/png;base64,{html.escape(str(logo))}">'
        if logo
        else ""
    )

    if "kpis" in sections:
        kpis = body.get("kpis") or {}
        parts.append(
            "<h2>Executive summary</h2><table>"
            + _rows(
                [
                    ("Open findings", kpis.get("open_total", 0)),
                    *([
                        ("CVE findings (all states)", kpis["cve_findings"]),
                        ("Non-CVE findings (all states)", kpis["non_cve_findings"]),
                    ] if "cve_findings" in kpis and "non_cve_findings" in kpis else []),
                    ("Estate risk (worst open)", kpis.get("estate_risk") or "none"),
                    ("Past SLA deadline", kpis.get("breached", 0)),
                    ("Untriaged", kpis.get("untriaged", 0)),
                    ("Unassigned", kpis.get("unassigned", 0)),
                    ("Closed to date", kpis.get("closed_total", 0)),
                    (
                        "Closures confirmed by re-scan",
                        f"{kpis.get('machine_verified_closed', 0)} "
                        f"({kpis.get('machine_verification_rate', 0.0)}%)",
                    ),
                ]
            )
            + "</table>"
        )
    if "severity" in sections:
        severity = body.get("severity") or {}
        parts.append(
            "<h2>Open findings by severity</h2><table>"
            + _rows([(name.capitalize(), int(severity.get(name, 0))) for name in _SEVERITIES])
            + "</table>"
        )
    if "sla" in sections:
        sla = body.get("sla") or {}
        parts.append(
            "<h2>Remediation against SLA</h2><table>"
            + _rows([(label, int(sla.get(key, 0))) for key, label in _SLA_LABELS.items()])
            + "</table>"
        )
    if "trend" in sections:
        trend = body.get("trend") or []
        rows = "".join(
            "<tr><td>{date}</td><td>{open_total}</td><td>{breached}</td><td>{risk}</td></tr>".format(
                date=html.escape(_fmt_date(point.get("recorded_at"))[:10]),
                open_total=int(point.get("open_total", 0)),
                breached=int(point.get("breached", 0)),
                risk=html.escape(str(point.get("estate_risk") or "-")),
            )
            for point in trend
        )
        parts.append(
            "<h2>Risk trend</h2><table><tr><th>Date</th><th>Open</th><th>Breached</th>"
            "<th>Estate risk</th></tr>" + (rows or "<tr><td colspan=4>No snapshots</td></tr>")
            + "</table>"
        )
    if "top_findings" in sections:
        rows = "".join(
            "<tr><td>{title}</td><td>{asset}</td><td>{sev}</td><td>{score}</td>"
            "<td>{state}</td></tr>".format(
                title=html.escape(str(item.get("cve") or item.get("title") or "")),
                asset=html.escape(_asset_label(item)),
                sev=html.escape(str(item.get("severity") or "")),
                score=html.escape(_fmt_number(item.get("contextual_score"))),
                state=html.escape(str(item.get("state") or "")),
            )
            for item in body.get("top_findings") or []
        )
        parts.append(
            "<h2>Highest-risk open findings</h2><table><tr><th>Finding</th><th>Asset</th>"
            "<th>Severity</th><th>Score</th><th>State</th></tr>"
            + (rows or "<tr><td colspan=5>No open findings</td></tr>")
            + "</table>"
        )
        for item in body.get("top_findings") or []:
            details = _finding_details(item)
            if details:
                parts.append("<h3>" + html.escape(str(item.get("title") or item.get("template_id") or "Finding"))
                             + "</h3><table>" + _rows(details) + "</table>")
    if "assets" in sections:
        assets = body.get("assets") or {}
        parts.append(
            "<h2>Asset coverage</h2><table>"
            + _rows(
                [
                    ("Assets", assets.get("total", 0)),
                    ("Active", assets.get("active", 0)),
                    ("With an owner", assets.get("with_owner", 0)),
                    ("Without an owner", assets.get("without_owner", 0)),
                    ("Owner coverage", _fmt_percent(assets.get("owner_coverage_pct"))),
                ]
            )
            + "</table>"
        )
    if "risk_acceptance" in sections:
        register = body.get("risk_acceptance") or {}
        rows = "".join(
            "<tr><td>{title}</td><td>{owner}</td><td>{requested}</td><td>{approved}</td>"
            "<td>{until}</td><td>{status}</td></tr>".format(
                title=html.escape(
                    str(entry.get("cve") or entry.get("title") or entry.get("vuln_id") or "")
                ),
                owner=html.escape(str(entry.get("asset_owner") or entry.get("assignee") or "-")),
                requested=html.escape(str(entry.get("requested_by") or "-")),
                approved=html.escape(str(entry.get("approved_by") or "-"))
                # The register's own warning label, next to the name that
                # carries it rather than in a footnote.
                + (" (self-approved)" if entry.get("self_approved") else ""),
                until=html.escape(_fmt_date(entry.get("until"))),
                status=html.escape(str(entry.get("status") or "")),
            )
            for entry in register.get("entries") or []
        )
        parts.append(
            "<h2>Accepted risk register</h2><table>"
            + _rows(
                [
                    ("Acceptances in force", register.get("active", 0)),
                    ("Lapsed in this period", register.get("expired", 0)),
                    ("Approved by the requester", register.get("self_approved", 0)),
                ]
            )
            + "</table><table><tr><th>Finding</th><th>Owner</th><th>Requested by</th>"
            "<th>Approved by</th><th>Until</th><th>Status</th></tr>"
            + (rows or "<tr><td colspan=6>No accepted risk</td></tr>")
            + "</table>"
            + (
                f"<p class=note>{int(register.get('truncated', 0))} further "
                "acceptances not shown; the full register is the CSV export.</p>"
                if register.get("truncated")
                else ""
            )
        )
    if "compliance" in sections:
        for framework in body.get("compliance") or []:
            ru = _is_ru_framework(framework)
            score = framework.get("coverage_score")
            block = [
                f"<h2>{html.escape(str(framework.get('name')))} "
                f"{html.escape(str(framework.get('version')))}</h2>",
                f"<p class=note>{html.escape(_RU_NO_SOURCE_NOTE if ru else _NO_SOURCE_NOTE)}</p>"
                f"<p class=note>{html.escape(str(framework.get('scope_note') or ''))}</p>",
                "<table>"
                + _rows(
                    [
                        (
                            _score_label(framework),
                            f"{framework.get('controls_passed', 0)}/"
                            f"{framework.get('controls_assessed', 0)}"
                            + (f" ({score}%)" if score is not None else ""),
                        ),
                        (
                            "Не оценено" if ru else "No source data",
                            framework.get("controls_not_assessed", 0),
                        ),
                    ]
                )
                + "</table>",
            ]
            controls = framework.get("controls") or []
            if controls:
                rows = "".join(
                    "<tr><td>{cid}</td><td>{title}</td><td class='{cls}'>{status}</td>"
                    "<td>{failing}</td><td>{recommendation}</td></tr>".format(
                        cid=html.escape(spreadsheet.control_ref(control)),
                        title=html.escape(str(control.get("title"))),
                        cls=html.escape(str(control.get("status"))),
                        status=html.escape(_status_label(framework, control.get("status"))),
                        failing=int(control.get("failing_count", 0)),
                        recommendation=html.escape(str(control.get("recommendation") or "")),
                    )
                    for control in controls
                )
                heads = "".join(
                    f"<th>{html.escape(name)}</th>" for name in _control_headers(framework)
                )
                block.append("<table><tr>" + heads + "</tr>" + rows + "</table>")
            parts.append("".join(block))

    footer = html.escape(str(brand.get("footer_text") or "Confidential"))
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        f"<title>{html.escape(str(body.get('title') or 'Security report'))}</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,Segoe UI,Helvetica,Arial,sans-serif;"
        "color:#0f172a;margin:0;padding:32px;background:#fff;}"
        f"h1{{color:{primary};font-size:24px;margin:0 0 4px}}"
        f"header{{border-bottom:3px solid {accent};padding-bottom:12px;margin-bottom:24px}}"
        "h2{font-size:16px;margin:28px 0 8px}"
        "table{border-collapse:collapse;width:100%;margin-bottom:8px;font-size:13px}"
        "th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left}"
        "th{background:#f1f5f9;font-weight:600}"
        ".note{color:#64748b;font-size:12px;margin:4px 0 10px}"
        ".failed{color:#b91c1c;font-weight:600}.passed{color:#15803d}"
        ".not_assessed{color:#64748b}"
        ".logo{max-height:40px;margin-bottom:8px;display:block}"
        "footer{margin-top:32px;border-top:1px solid #e2e8f0;padding-top:8px;"
        "color:#64748b;font-size:12px}"
        "</style></head><body><header>"
        + header_logo
        + f"<h1>{html.escape(str(body.get('title') or 'Security report'))}</h1>"
        f"<div class=note>Generated {html.escape(_fmt_date(body.get('generated_at')))}"
        f" &middot; trend window {int(body.get('period_days', 90))} days</div>"
        "</header>"
        + "".join(parts)
        + f"<footer>{footer}</footer></body></html>"
    )


# -------------------------------------------------------------------------- JSON


def render_json(body: dict[str, Any]) -> str:
    return json.dumps(body, indent=2, sort_keys=False, default=str)


def render(body: dict[str, Any], fmt: str) -> bytes:
    if fmt == "pdf":
        return render_pdf(body)
    if fmt == "html":
        return render_html(body).encode("utf-8")
    if fmt == "json":
        return render_json(body).encode("utf-8")
    if fmt == "csv":
        return spreadsheet.render_csv(body)
    if fmt == "xlsx":
        return spreadsheet.render_xlsx(body)
    raise ValueError(f"unknown report format {fmt!r}; expected one of {', '.join(FORMATS)}")
