"""CSP for the static console: no executable inline script, script-src 'self'."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from tests.conftest import configured_client, requires_postgres

ROOT = Path(__file__).resolve().parents[1]
EXPORT = ROOT / "web-next" / "out"
_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_TYPE = re.compile(r"""\btype\s*=\s*['"]([^'"]*)['"]""", re.IGNORECASE)
_SRC = re.compile(r"""\bsrc\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
_CLASSIC = {"", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript"}


def _executable_inline(html: str) -> list[str]:
    found = []
    for attrs, body in _SCRIPT.findall(html):
        if _SRC.search(attrs):
            continue
        kind = (_TYPE.search(attrs).group(1) if _TYPE.search(attrs) else "").strip().lower()
        if kind in _CLASSIC or kind in {"module", "importmap", "speculationrules"}:
            found.append(body[:40])
    return found


def _assert_console_html(html: str, label: str) -> None:
    assert not _executable_inline(html), label
    boot = re.search(r"<script\b[^>]*\bsrc\s*=\s*['\"]/appearance-boot\.js['\"][^>]*>", html)
    assert boot, label
    assert re.search(r"\b(?:async|defer)\b", boot.group(0)) is None, label
    body = re.search(r"<body\b", html)
    assert body and boot.start() < body.start(), label


@pytest.mark.skipif(not (EXPORT / "index.html").is_file(), reason="web-next/out is produced by npm run build")
def test_built_export_has_no_executable_inline_script():
    """Every exported page, including a dynamic detail route, is script-src 'self' safe."""
    pages = sorted(EXPORT.rglob("*.html"))
    assert pages, "export contained no HTML"
    assert (EXPORT / "runs" / "view.html").is_file()
    for path in pages:
        html = path.read_text(encoding="utf-8")
        label = str(path.relative_to(EXPORT))
        _assert_console_html(html, label)
        for match in re.finditer(r"""\bsrc\s*=\s*['"]([^'"]+)['"]""", html):
            src = match.group(1)
            if not (src.startswith("/_next/static/") or src == "/appearance-boot.js"):
                continue
            file = EXPORT / src.lstrip("/")
            assert file.is_file(), f"{label} missing {src}"
            if "/_next/static/csp/" in src:
                digest = file.name.removesuffix(".js")
                assert hashlib.sha256(file.read_bytes()).hexdigest() == digest


@requires_postgres
def test_static_console_is_served_under_script_src_self(tmp_path: Path, monkeypatch) -> None:
    web = tmp_path / "web"
    chunk = web / "_next" / "static" / "chunks"
    csp = web / "_next" / "static" / "csp"
    chunk.mkdir(parents=True)
    csp.mkdir(parents=True)
    flight = 'self.__next_f.push([1,"detail"])'
    digest = hashlib.sha256(flight.encode()).hexdigest()
    (csp / f"{digest}.js").write_text(flight, encoding="utf-8")
    (chunk / "app.js").write_text("/* chunk */", encoding="utf-8")
    (web / "appearance-boot.js").write_text("/* boot */", encoding="utf-8")
    shell = (
        '<html class="dark"><head><script src="/appearance-boot.js"></script></head>'
        '<body><script src="/_next/static/chunks/app.js" async=""></script>'
        f'<script src="/_next/static/csp/{digest}.js"></script></body></html>'
    )
    (web / "index.html").write_text(shell, encoding="utf-8")
    (web / "login.html").write_text(shell.replace("</body>", "<!-- login --></body>"), encoding="utf-8")
    view = web / "runs"
    view.mkdir()
    (view / "view.html").write_text(shell.replace("</body>", "<!-- view --></body>"), encoding="utf-8")

    client = configured_client(tmp_path, monkeypatch, web_dist=web, api_docs_enabled=False)
    for path in ("/", "/login", "/runs/view"):
        response = client.get(path)
        assert response.status_code == 200, path
        csp_header = response.headers.get("content-security-policy") or ""
        script_src = next(
            part.strip() for part in csp_header.split(";") if part.strip().startswith("script-src")
        )
        assert script_src == "script-src 'self'", path
        assert "unsafe-inline" not in script_src
        assert "style-src 'self' 'unsafe-inline'" in csp_header
        assert response.headers.get("x-request-id")
        assert response.headers.get("x-content-type-options") == "nosniff"
        _assert_console_html(response.text, path)
        assert "/_next/static/chunks/app.js" in response.text

    assert "/* chunk */" in client.get("/_next/static/chunks/app.js").text
    assert flight in client.get(f"/_next/static/csp/{digest}.js").text
    # Root JS is not under the /_next mount: the catch-all serves the file
    # itself, and a missing path still falls through to the HTML shell.
    boot = client.get("/appearance-boot.js")
    assert boot.status_code == 200
    assert boot.text == "/* boot */"
    assert boot.headers["content-type"].split(";")[0] == "text/javascript"
    missing = client.get("/no-such-console-file.js")
    assert missing.status_code == 200
    assert missing.text == shell
    assert missing.headers["content-type"].startswith("text/html")
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/auth/saml/metadata").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    docs = client.get("/docs")
    assert docs.status_code == 404
    assert "swagger" not in docs.text.lower()
    assert client.get("/redoc").status_code == 404
