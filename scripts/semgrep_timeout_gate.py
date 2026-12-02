#!/usr/bin/env python3
"""Fail the SAST stage when a Semgrep report contains a rule timeout.

``scripts/ci-semgrep.sh`` records the full scan with ``--no-error`` so WARNING
findings and expected parse errors (vendored tools, Helm templates) stay
visible without going red. Semgrep still exits 0 in that mode when a rule
hits its per-file time limit: the text summary says the scan succeeded, and
the only evidence is an ``errors[]`` entry of type ``Timeout``. A rule that
did not finish may have dropped a finding, so this gate rejects those entries
and leaves every other error type alone.

The message names the path and the rule. It does not print the finding list
or the engine's message, both of which can be large.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# ``TimeoutDuringInterfile`` is the interfile cousin of ``Timeout``. Both mean
# the rule did not finish. Parse errors and the other engine warnings are not
# in this set: those already show up in a green CI run and must stay green.
_TIMEOUT_TYPES = frozenset({"Timeout", "TimeoutDuringInterfile"})
_FIELD_LIMIT = 240


def _is_timeout(error_type: object) -> bool:
    if isinstance(error_type, str):
        return error_type in _TIMEOUT_TYPES
    if isinstance(error_type, dict):
        return any(isinstance(key, str) and key in _TIMEOUT_TYPES for key in error_type)
    if isinstance(error_type, list):
        # Semgrep 1.177 encodes a variant that carries data as a list, for
        # example ["PartialParsing", [spans]]. Those spans are themselves
        # lists, and `list in set` raises TypeError. Only string tags count,
        # so a parse error cannot take the build down.
        return any(isinstance(item, str) and item in _TIMEOUT_TYPES for item in error_type)
    return False


def _short(value: str) -> str:
    if len(value) <= _FIELD_LIMIT:
        return value
    return value[:_FIELD_LIMIT] + "…"


def _path_of(error: dict) -> str:
    path = error.get("path")
    if isinstance(path, str) and path.strip():
        return path.strip()
    spans = error.get("spans")
    if isinstance(spans, list):
        for span in spans:
            if not isinstance(span, dict):
                continue
            file_name = span.get("file")
            if isinstance(file_name, str) and file_name.strip():
                return file_name.strip()
    return "<unknown>"


def _rule_of(error: dict) -> str:
    for key in ("rule_id", "ruleId", "check_id"):
        value = error.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "<unknown>"


def timeout_findings(report: dict) -> list[tuple[str, str]]:
    """Return ``(path, rule)`` for every timeout error in a Semgrep report."""
    errors = report.get("errors", [])
    if errors is None:
        return []
    if not isinstance(errors, list):
        raise ValueError("semgrep report field errors is not a list")
    found: list[tuple[str, str]] = []
    for error in errors:
        if not isinstance(error, dict) or not _is_timeout(error.get("type")):
            continue
        found.append((_path_of(error), _rule_of(error)))
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exit 1 when a Semgrep JSON report contains a rule timeout."
    )
    parser.add_argument("report", type=Path, help="Path to the Semgrep JSON report")
    args = parser.parse_args(argv)
    try:
        payload = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"[sast] cannot read semgrep report {args.report}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(payload, dict):
        print(f"[sast] semgrep report {args.report} is not a JSON object", file=sys.stderr)
        return 1
    try:
        found = timeout_findings(payload)
    except ValueError as exc:
        print(f"[sast] {exc} in {args.report}", file=sys.stderr)
        return 1
    if not found:
        return 0
    print(
        f"[sast] {len(found)} semgrep rule timeout(s); a partial scan is not a green build",
        file=sys.stderr,
    )
    for path, rule in found:
        print(f"[sast] timeout: {_short(path)} rule {_short(rule)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
